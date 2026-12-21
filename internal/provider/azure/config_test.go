package azure

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/spf13/pflag"

	"github.com/plombardi89/codebox/internal/provider"
)

func TestResolveSubscriptionID(t *testing.T) {
	found := &provider.Box{Name: "mybox", Resources: map[string]string{KeySubscriptionID: "recorded"}}
	fresh := &provider.Box{Name: "mybox"}

	tests := []struct {
		name    string
		env     string
		flag    string
		box     *provider.Box
		want    string
		wantErr string
	}{
		{name: "recorded beats environment", env: "from-env", box: found, want: "recorded"},
		{name: "matching flag is accepted", flag: "RECORDED", box: found, want: "recorded"},
		{name: "conflicting flag is refused", flag: "other", box: found, wantErr: "different subscription"},
		{name: "flag applies to a new box", env: "from-env", flag: "from-flag", box: fresh, want: "from-flag"},
		{name: "environment applies to a new box", env: "from-env", box: fresh, want: "from-env"},
		{name: "no box (discovery) uses the flag", env: "from-env", flag: "from-flag", want: "from-flag"},
		{name: "nothing set is refused", box: fresh, wantErr: "AZURE_SUBSCRIPTION_ID"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("AZURE_SUBSCRIPTION_ID", tt.env)

			got, err := resolveSubscriptionID(&Config{SubscriptionID: tt.flag}, tt.box)

			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want it to mention %q", err, tt.wantErr)
				}

				// Only a machine with no subscription at all is not
				// configured: a flag at odds with the box's is a mistake.
				if notConfigured := tt.flag == ""; errors.Is(err, provider.ErrNotConfigured) != notConfigured {
					t.Errorf("error = %v, want ErrNotConfigured: %v", err, notConfigured)
				}

				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseConfig_RecordsExplicitFlags(t *testing.T) {
	p := &azureProvider{}
	fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
	p.RegisterFlags(fs)

	if err := fs.Parse([]string{"--azure-vm-size", "standard_d4ads_v6"}); err != nil {
		t.Fatalf("parsing flags: %v", err)
	}

	raw, err := p.ParseConfig(fs, nil)
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}

	cfg, ok := raw.(*Config)
	if !ok {
		t.Fatalf("ParseConfig returned %T", raw)
	}

	if !cfg.VMSizeSet || cfg.LocationSet || cfg.ImageSet {
		t.Errorf("VMSizeSet=%v LocationSet=%v ImageSet=%v, want true, false and false", cfg.VMSizeSet,
			cfg.LocationSet, cfg.ImageSet)
	}

	if cfg.Location != DefaultLocation || cfg.Image != DefaultImage {
		t.Errorf("Location = %q, Image = %q; want the defaults", cfg.Location, cfg.Image)
	}
}

func TestParseConfig_RecordsAnExplicitImage(t *testing.T) {
	t.Parallel()

	p := &azureProvider{}
	fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
	p.RegisterFlags(fs)

	if err := fs.Parse([]string{"--azure-image", armImage}); err != nil {
		t.Fatalf("parsing flags: %v", err)
	}

	raw, err := p.ParseConfig(fs, nil)
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}

	if cfg, ok := raw.(*Config); !ok || !cfg.ImageSet || cfg.Image != armImage || cfg.VMSizeSet {
		t.Errorf("ParseConfig = %+v, want image %q, set explicitly, and nothing else", raw, armImage)
	}
}

// TestNoGuestAgent: Azure has an agent of its own; a box's VM is not given
// the QEMU guest agent.
func TestNoGuestAgent(t *testing.T) {
	t.Parallel()

	p, f := newTestProvider(t)
	rg, name := where(upBox(t, p).Box)

	data, err := base64.StdEncoding.DecodeString(deref(f.model(t, rg, name).Properties.OSProfile.CustomData))
	if err != nil || !strings.HasPrefix(string(data), "#cloud-config\n") {
		t.Fatalf("expected a cloud-init document in custom data: %v", err)
	}

	if strings.Contains(string(data), "qemu-guest-agent") {
		t.Error("the provider's VMs are given the QEMU guest agent")
	}
}
