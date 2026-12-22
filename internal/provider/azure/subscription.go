package azure

import (
	"context"
	"errors"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// ActiveSubscription follows the Azure CLI's current account, once per command.
const ActiveSubscription = "active"

var subscriptionID = regexp.MustCompile(`(?i)^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)

func ValidSubscriptionID(id string) bool { return subscriptionID.MatchString(id) }

// CurrentSubscription reads only the selected subscription. Never include CLI
// output in an error: it can contain account and tenant information.
func CurrentSubscription(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "az", "account", "show", "--query", "id", "--output", "tsv", "--only-show-errors")
	cmd.WaitDelay = time.Second

	out, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		switch {
		case ctx.Err() != nil:
			return "", ctx.Err()
		case errors.Is(err, exec.ErrNotFound):
			return "", errors.New("could not find Azure CLI (az). Install Azure CLI or configure a fixed subscription ID")
		case errors.As(err, &exit) && strings.Contains(strings.ToLower(string(exit.Stderr)), "az login"):
			return "", errors.New("not signed in to Azure CLI. Run 'az login' and retry")
		default:
			return "", errors.New("could not read the active Azure subscription. Check 'az account show' or select one with 'az account set --subscription <subscription>'")
		}
	}

	id := strings.TrimSpace(string(out))
	if !ValidSubscriptionID(id) {
		return "", errors.New("no valid active Azure subscription. Run 'az account set --subscription <subscription>' and retry")
	}

	return id, nil
}
