package scaleway

import (
	"errors"

	"github.com/scaleway/scaleway-sdk-go/api/instance/v1"
	"github.com/scaleway/scaleway-sdk-go/scw"
)

var (
	ErrInvalidZone          = errors.New("invalid zone")
	ErrServerTypeNotFound   = errors.New("server type not found")
	ErrImageNotFound        = errors.New("no configured image resolves for server type arch")
	ErrNoMatchingServerType = errors.New("no configured server type matches requested capability")
	ErrInstanceNotFound     = errors.New("instance not found")
	ErrReservedTagPrefix    = errors.New("reserved tag prefix")
)

// deployCandidate is a fully-resolved server type + image pair ready for use
// in CreateServer. Candidates are built once in New() and filtered at deploy
// time by the requested Capability arch.
type deployCandidate struct {
	rawType    string
	zone       scw.Zone
	serverType *instance.ServerType
	// imageID is the zone- and type-specific ID resolved from the configured
	// image label list. The first label compatible with the server type wins.
	imageID   string
	imageName string
}
