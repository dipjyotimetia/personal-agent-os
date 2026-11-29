package runtime

import (
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/worker"
	"go.temporal.io/sdk/workflow"
)

// RegisterWorkflow registers AgentRun under its stable name.
func RegisterWorkflow(r worker.WorkflowRegistry, wf *Workflows) {
	r.RegisterWorkflowWithOptions(wf.AgentRun, workflow.RegisterOptions{Name: WorkflowAgentRun})
}

// RegisterAgentActivities registers the DB activities served on the agent
// workflow task queue (everything except the model call).
func RegisterAgentActivities(r worker.ActivityRegistry, a *Activities) {
	reg := func(fn any, name string) { r.RegisterActivityWithOptions(fn, activity.RegisterOptions{Name: name}) }
	reg(a.LoadRun, ActLoadRun)
	reg(a.SetRunStatus, ActSetRunStatus)
	reg(a.BuildContext, ActBuildContext)
	reg(a.PersistProposals, ActPersistProposals)
	reg(a.Authorize, ActAuthorize)
	reg(a.ConsumeWakeup, ActConsumeWakeup)
	reg(a.CommitStep, ActCommitStep)
	reg(a.FinalizeRun, ActFinalizeRun)
}

// RegisterModelActivities registers CompleteModelStep (model task queue).
func RegisterModelActivities(r worker.ActivityRegistry, a *Activities) {
	r.RegisterActivityWithOptions(a.CompleteModelStep, activity.RegisterOptions{Name: ActCompleteModelStep})
}

// ModelTaskQueue returns the effective model activity task queue.
func (w *Workflows) ModelTaskQueue() string { return w.Config.withDefaults().ModelTaskQueue }

// NewWorkers returns the agent workflow worker (workflow + DB activities on
// agentQueue, default agent-workflow-v1) and the model activity worker
// (wf.Config.ModelTaskQueue, default model-activity-v1). The caller starts
// and stops them.
func NewWorkers(c client.Client, wf *Workflows, a *Activities, agentQueue string, opts worker.Options) (agent, model worker.Worker) {
	if agentQueue == "" {
		agentQueue = TaskQueueAgentWorkflow
	}
	agent = worker.New(c, agentQueue, opts)
	RegisterWorkflow(agent, wf)
	RegisterAgentActivities(agent, a)
	model = worker.New(c, wf.ModelTaskQueue(), opts)
	RegisterModelActivities(model, a)
	return agent, model
}
