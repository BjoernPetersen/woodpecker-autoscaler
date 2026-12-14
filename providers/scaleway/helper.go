package scaleway

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/rs/zerolog/log"
	"github.com/scaleway/scaleway-sdk-go/api/instance/v1"
	"github.com/scaleway/scaleway-sdk-go/api/marketplace/v2"
	"github.com/scaleway/scaleway-sdk-go/scw"

	"go.woodpecker-ci.org/autoscaler/engine"
)

// resolveCandidates resolves each "type:zone" entry from --scaleway-server-types.
// For each entry it fetches the ServerType (to get arch, ncpus, ram) and then
// finds the first image label from --scaleway-images that has a local image in
// that zone compatible with that server type. Entries that don't resolve are
// skipped with a warning. Hard error if no candidates survive.
func (p *provider) resolveCandidates(ctx context.Context, rawEntries []string) error {
	api := instance.NewAPI(p.client)

	for _, raw := range rawEntries {
		rawType, rawZone, _ := strings.Cut(raw, ":")
		if rawZone == "" {
			log.Error().Str("entry", raw).Msg("scaleway: server type entry missing zone (expected type:zone), skipping")
			continue
		}

		zone := scw.Zone(rawZone)
		if !zone.Exists() {
			return fmt.Errorf("%w: %s (from entry %q)", ErrInvalidZone, rawZone, raw)
		}

		const pageSize = 100
		resp, err := api.ListServersTypes(&instance.ListServersTypesRequest{
			Zone:    zone,
			PerPage: scw.Uint32Ptr(pageSize),
		}, scw.WithContext(ctx))
		if err != nil {
			return fmt.Errorf("scaleway: ListServersTypes zone=%s: %w", zone, err)
		}

		st, ok := resp.Servers[rawType]
		if !ok {
			log.Warn().Str("type", rawType).Str("zone", rawZone).Msg("scaleway: server type not found in zone, skipping")
			continue
		}
		if st.EndOfService {
			log.Warn().Str("type", rawType).Str("zone", rawZone).Msg("scaleway: server type is end-of-service, skipping")
			continue
		}

		archStr := string(st.Arch)
		imageID, imageName, err := p.resolveImage(ctx, zone, rawType)
		if err != nil {
			log.Warn().Str("type", rawType).Str("zone", rawZone).Str("arch", archStr).
				Msgf("scaleway: no image resolved (%s), skipping entry", err)
			continue
		}

		log.Info().
			Str("type", rawType).
			Str("zone", rawZone).
			Str("arch", archStr).
			Str("image", imageName).
			Str("image_id", imageID).
			Uint32("ncpus", st.Ncpus).
			Uint64("ram_bytes", st.RAM).
			Msg("scaleway: resolved deploy candidate")

		p.candidates = append(p.candidates, deployCandidate{
			rawType:    rawType,
			zone:       zone,
			serverType: st,
			imageID:    imageID,
			imageName:  imageName,
		})
	}

	if len(p.candidates) == 0 {
		return fmt.Errorf("scaleway: no valid deploy candidates after resolving --scaleway-server-types")
	}

	return nil
}

// resolveImage tries each marketplace label in p.images in order and returns
// the first one that has a local image in the given zone compatible with the
// given commercial type (which implies the right architecture).
func (p *provider) resolveImage(ctx context.Context, zone scw.Zone, commercialType string) (imageID, imageLabel string, err error) {
	api := marketplace.NewAPI(p.client)
	for _, label := range p.images {
		img, err := api.GetLocalImageByLabel(&marketplace.GetLocalImageByLabelRequest{
			ImageLabel:     label,
			Zone:           zone,
			CommercialType: commercialType,
			Type:           p.localImageType(),
		}, scw.WithContext(ctx))
		if err != nil {
			log.Debug().Str("label", label).Str("zone", string(zone)).Str("type", commercialType).
				Msgf("scaleway: image label did not resolve: %s", err)
			continue
		}
		return img.ID, label, nil
	}
	return "", "", fmt.Errorf("%w: tried %v for type=%s zone=%s", ErrImageNotFound, p.images, commercialType, zone)
}

// localImageType returns the marketplace local image type matching the
// configured boot volume type: SBS volumes need instance_sbs images, local
// volumes need instance_local images.
func (p *provider) localImageType() marketplace.LocalImageType {
	if p.storageType == instance.VolumeVolumeTypeSbsVolume {
		return marketplace.LocalImageTypeInstanceSbs
	}
	return marketplace.LocalImageTypeInstanceLocal
}

// getInstance looks up a single instance of this pool by name across all
// Scaleway zones. Returns ErrInstanceNotFound if no matching instance exists.
func (p *provider) getInstance(ctx context.Context, name string) (*instance.Server, error) {
	api := instance.NewAPI(p.client)
	for _, zone := range scw.AllZones {
		resp, err := api.ListServers(&instance.ListServersRequest{
			Zone:    zone,
			Project: p.projectID,
			Name:    new(name),
			Tags:    []string{poolTag(p.config.PoolID)},
		}, scw.WithContext(ctx))
		if err != nil {
			return nil, err
		}
		if resp.TotalCount > 0 {
			if resp.TotalCount > 1 {
				log.Warn().Msg("scaleway: found multiple instances with the same name, this may indicate orphaned resources")
			}
			return resp.Servers[0], nil
		}
	}
	return nil, fmt.Errorf("%w: %s", ErrInstanceNotFound, name)
}

// getAllInstances returns every instance of this pool across all Scaleway
// zones. Only the pool tag identifies membership: the operator-supplied tags
// in p.tags are applied at creation and may be reconfigured afterwards, so
// filtering on them would hide instances deployed under an earlier config.
func (p *provider) getAllInstances(ctx context.Context) ([]*instance.Server, error) {
	api := instance.NewAPI(p.client)
	var instances []*instance.Server
	for _, zone := range scw.AllZones {
		resp, err := api.ListServers(&instance.ListServersRequest{
			Zone:    zone,
			Project: p.projectID,
			Tags:    []string{poolTag(p.config.PoolID)},
			PerPage: scw.Uint32Ptr(100), //nolint:mnd
		}, scw.WithContext(ctx), scw.WithAllPages())
		if err != nil {
			return nil, err
		}
		if resp.TotalCount > 0 {
			instances = append(instances, resp.Servers...)
		}
	}
	return instances, nil
}

// isResourceUnavailable reports whether the error indicates the requested
// server type has no capacity in the zone (soft error, try next candidate).
func isResourceUnavailable(err error) bool {
	if scwErr, ok := errors.AsType[*scw.ResponseError](err); ok {
		return scwErr.Message == "server_type_unavailable" || scwErr.StatusCode == http.StatusServiceUnavailable
	}
	return false
}

// poolTag is the tag every instance of this pool carries, mirroring the pool
// label the label-capable providers use.
func poolTag(poolID string) string {
	return engine.LabelPool + "=" + poolID
}
