package azure

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
)

// vmSKUType is the resource type of the SKUs that are VM sizes.
const vmSKUType = "virtualMachines"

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

// checkVMSize checks that Azure offers the VM size vmSize to c's subscription
// in location: that it is a VM size the region has, and that the
// subscription may use there. Azure checks neither until it creates the VM,
// which comes last, and on 'up --recreate' after the box's old VM and its
// disk are gone.
//
// Sizes are compared as Azure does, whatever their case. A size the
// subscription may not use in some of the region's availability zones is
// accepted: a box's VM is in none.
func checkVMSize(ctx context.Context, c *clients, vmSize, location string) error {
	region, err := regionName(location)
	if err != nil {
		return err
	}

	pager := c.skus.NewListPager(&armcompute.ResourceSKUsClientListOptions{
		Filter: to.Ptr("location eq '" + region + "'"),
	})

	var (
		offersVMs, usable bool
		restricted        []string
	)

	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("listing the VM sizes Azure offers subscription %s in %s: %w", c.subID, region, err)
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
			usable = usable || len(reasons) == 0
			restricted = append(restricted, reasons...)
		}
	}

	switch {
	case usable:
		return nil

	case len(restricted) > 0:
		return fmt.Errorf("VM size %q is not available to subscription %s in %s (%s); choose another with "+
			"--azure-vm-size, or ask Azure support to enable it", vmSize, c.subID, region,
			strings.Join(slices.Compact(slices.Sorted(slices.Values(restricted))), ", "))

	case !offersVMs:
		return fmt.Errorf("subscription %s is offered no VM sizes in %q; is --azure-location an Azure region?",
			c.subID, location)

	default:
		return fmt.Errorf("VM size %q is not offered in %s (--azure-vm-size); 'az vm list-skus --location %s "+
			"--resource-type %s --output table' lists the sizes there", vmSize, region, region, vmSKUType)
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
