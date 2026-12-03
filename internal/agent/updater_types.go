package agent

import "errors"

// UpdateCheckOutcome 表示一次更新检查/升级请求的明确结果分类。
type UpdateCheckOutcome string

const (
	UpdateOutcomeUpToDate   UpdateCheckOutcome = "up_to_date"
	UpdateOutcomeInProgress UpdateCheckOutcome = "in_progress"
	UpdateOutcomeUpdating   UpdateCheckOutcome = "updating"
	UpdateOutcomeLocked     UpdateCheckOutcome = "locked"
	UpdateOutcomeSkipped    UpdateCheckOutcome = "skipped"
	UpdateOutcomeFailed     UpdateCheckOutcome = "failed"
)

// ErrUpdateInProgress 表示已有另一个更新任务正在执行中。
var ErrUpdateInProgress = errors.New("更新任务正在进行中")
