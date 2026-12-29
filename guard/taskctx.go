package guard

import (
	"context"

	"github.com/BaaRai/NeuroArtex/intercept"
)

// taskContext returns the task id and agent name from the intercept context.
// The task id is only used for the audit trail, so an absent value is fine.
func taskContext(ctx context.Context) (taskID, agentName string) {
	scope, ok := intercept.TargetScopeFromContext(ctx)
	if !ok {
		return "", ""
	}
	return scope.TaskID, ""
}
