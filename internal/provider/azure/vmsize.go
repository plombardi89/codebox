package azure

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"

	"github.com/plombardi89/codebox/internal/provider"
)

// vmSKUType is the resource type of the SKUs that are VM sizes.
const vmSKUType = "virtualMachines"

// The capabilities of a VM size's SKU that say what VMs of the size can
// boot from.
const (
	capArch            = "CpuArchitectureType"
	capGenerations     = "HyperVGenerations"
	capDiskControllers = "DiskControllerTypes"
	capAccelNet        = "AcceleratedNetworkingEnabled"
)

// sizeSpec is what a VM size runs, as its SKU says.
type sizeSpec struct {
	// arch is the CPU architecture of its VMs: "x64" or "Arm64".
	arch string

	// generations are the Hyper-V generations of the VMs it runs, or nil
	// if its SKU does not say.
	generations []string

	// diskControllers are the disk controllers its VMs have: "SCSI",
	// "NVMe", or both. A SKU that names none has SCSI.
	diskControllers []string

	// accelNet is whether its VMs can have accelerated networking.
	accelNet bool
}

// sizeOfSKU returns what sku, a VM size's SKU, says the size runs. A
// capability the SKU does not have is Azure's default: x64, and SCSI.
func sizeOfSKU(sku *armcompute.ResourceSKU) *sizeSpec {
	caps := map[string]string{}

	for _, c := range sku.Capabilities {
		if c != nil && c.Name != nil && c.Value != nil {
			caps[strings.ToLower(*c.Name)] = *c.Value
		}
	}

	capability := func(name string) string { return caps[strings.ToLower(name)] }

	size := &sizeSpec{
		arch:            capability(capArch),
		generations:     listOf(capability(capGenerations)),
		diskControllers: listOf(capability(capDiskControllers)),
		accelNet:        strings.EqualFold(capability(capAccelNet), "true"),
	}

	if size.arch == "" {
		size.arch = string(armcompute.ArchitectureX64)
	}

	if len(size.diskControllers) == 0 {
		size.diskControllers = []string{string(armcompute.DiskControllerTypesSCSI)}
	}

	return size
}

// listOf returns the items of a capability's value, a list such as
// "SCSI, NVMe".
func listOf(value string) []string {
	var out []string

	for item := range strings.SplitSeq(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}

	return out
}

// containsFold reports whether list has item, whatever its case.
func containsFold(list []string, item string) bool {
	return slices.ContainsFunc(list, func(s string) bool { return strings.EqualFold(s, item) })
}

// regionName returns the name of the region location names: Azure takes a
// region's display name, "Canada Central", for its name, "canadacentral".
func regionName(location string) (string, error) {
	name := strings.ToLower(strings.ReplaceAll(location, " ", ""))

	if name == "" || strings.IndexFunc(name, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	}) >= 0 {
		return "", fmt.Errorf("--azure-location %q is not an Azure region name", location)
	}

	return name, nil
}

// checkVMSize checks whether Azure offers vmSize to c's subscription in
// region (as returned by regionName) and returns the size's capabilities.
// Azure checks availability only when it creates the VM,
// which comes last, and on 'up --recreate' after the box's old VM and its
// disk are gone.
//
// Sizes are compared as Azure does, whatever their case. A size the
// subscription may not use in some of the region's availability zones is
// accepted: a box's VM is in none.
func checkVMSize(ctx context.Context, c *clients, vmSize, region string) (*sizeSpec, error) {
	pager := c.skus.NewListPager(&armcompute.ResourceSKUsClientListOptions{
		Filter: to.Ptr("location eq '" + region + "'"),
	})

	var (
		offersVMs  bool
		usable     *sizeSpec
		restricted []string
	)

	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("listing Azure VM sizes in %s: %w", region, err)
		}

		for _, sku := range page.Value {
			if sku == nil || !strings.EqualFold(deref(sku.ResourceType), vmSKUType) || !skuOfferedIn(sku, region) {
				continue
			}

			offersVMs = true

			if !strings.EqualFold(deref(sku.Name), vmSize) {
				continue
			}

			reasons := restrictionsIn(sku, region)
			if len(reasons) == 0 && usable == nil {
				usable = sizeOfSKU(sku)
			}

			restricted = append(restricted, reasons...)
		}
	}

	switch {
	case usable != nil:
		return usable, nil

	case len(restricted) > 0:
		return nil, &provider.SizeUnavailableError{
			Size: vmSize, Region: region,
			Reason: fmt.Sprintf("VM size %q is not available to this subscription in %s (%s)", vmSize, region,
				strings.Join(slices.Compact(slices.Sorted(slices.Values(restricted))), ", ")),
			Hint: "Choose another size with --azure-vm-size or ask Azure support to enable it for this subscription.",
		}

	case !offersVMs:
		return nil, fmt.Errorf("no VM sizes are available in %q for this subscription. Check --azure-location", region)

	default:
		return nil, &provider.SizeUnavailableError{
			Size: vmSize, Region: region, Reason: fmt.Sprintf("VM size %q is not offered in %s", vmSize, region),
			Hint: fmt.Sprintf("Choose another size with --azure-vm-size.\nList sizes: az vm list-skus --location %s --resource-type %s --output table", region, vmSKUType),
		}
	}
}

// skuOfferedIn reports whether a SKU is listed for region.
func skuOfferedIn(sku *armcompute.ResourceSKU, region string) bool {
	if slices.ContainsFunc(sku.Locations, func(l *string) bool { return isRegion(l, region) }) {
		return true
	}

	return slices.ContainsFunc(sku.LocationInfo, func(info *armcompute.ResourceSKULocationInfo) bool {
		return info != nil && isRegion(info.Location, region)
	})
}

// restrictionsIn returns why a SKU may not be used anywhere in region: the
// reason of each restriction of the region as a whole, such as
// NotAvailableForSubscription. A restriction to some of its zones is not one.
func restrictionsIn(sku *armcompute.ResourceSKU, region string) []string {
	var reasons []string

	for _, r := range sku.Restrictions {
		if r == nil || (r.Type != nil && *r.Type != armcompute.ResourceSKURestrictionsTypeLocation) {
			continue
		}

		locations := slices.Clone(r.Values)
		if r.RestrictionInfo != nil {
			locations = append(locations, r.RestrictionInfo.Locations...)
		}

		if !slices.ContainsFunc(locations, func(l *string) bool { return isRegion(l, region) }) {
			continue
		}

		reason := "restricted"
		if r.ReasonCode != nil {
			reason = string(*r.ReasonCode)
		}

		reasons = append(reasons, reason)
	}

	return reasons
}

// isRegion reports whether location names region.
func isRegion(location *string, region string) bool {
	if location == nil {
		return false
	}

	name, err := regionName(*location)

	return err == nil && name == region
}

// deref returns the string s points to, or "" for nil.
func deref(s *string) string {
	if s == nil {
		return ""
	}

	return *s
}
