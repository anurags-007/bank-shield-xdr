//go:build !windows

package winlog

import (
	"context"
	"errors"

	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/telemetry"
)

func ReadChannelEvents(_ context.Context, _ string, minRecordID int64, _ int) ([]telemetry.Event, int64, error) {
	return nil, minRecordID, errors.New("windows event log adapter unavailable on non-Windows host")
}
