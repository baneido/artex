package guard

import (
	"context"

	"github.com/Autumn-27/artex/intercept"
)

// taskContext returns the task id and agent name the intercept layer attached to
// ctx. The task id is only used for the audit trail, so an absent value is fine.
func taskContext(ctx context.Context) (taskID, agentName string) {
	return intercept.TaskInfo(ctx)
}
