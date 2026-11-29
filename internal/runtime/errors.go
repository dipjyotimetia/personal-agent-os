package runtime

import (
	"errors"

	"go.temporal.io/sdk/temporal"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

// actErr returns a non-retryable Temporal ApplicationError of type typ with a
// fixed safe message. The cause is never attached: activity errors are
// stored in workflow history, which must not contain payloads or internal
// details (PA-02-A06).
func actErr(typ, safe string) error {
	return temporal.NewNonRetryableApplicationError(safe, typ, nil)
}

// retryableErr is a retryable ApplicationError for transient infrastructure
// failures on paths that are idempotent by construction (DB CAS/unique).
func retryableErr(safe string) error {
	return temporal.NewApplicationError(safe, string(contracts.CodeUnavailable))
}

// errType returns the ApplicationError type of err, or "".
func errType(err error) string {
	var ae *temporal.ApplicationError
	if errors.As(err, &ae) {
		return ae.Type()
	}
	return ""
}

func domainErr(code contracts.ErrorCode, safe string) *contracts.DomainError {
	return contracts.NewError(code, safe)
}
