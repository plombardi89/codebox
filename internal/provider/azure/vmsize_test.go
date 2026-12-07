package azure

import (
	"slices"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
)

// TestVMSizeSKUs covers SKUs as Azure may describe them, beyond those the
// fake lists: a region named only in LocationInfo or by its display name,
// and restrictions with no type or reason.
func TestVMSizeSKUs(t *testing.T) {
	t.Parallel()

	region := DefaultLocation

	for name, tc := range map[string]struct {
		sku         armcompute.ResourceSKU
		offered     bool
		restriction []string
	}{
		"listed in LocationInfo alone": {
			sku: armcompute.ResourceSKU{LocationInfo: []*armcompute.ResourceSKULocationInfo{
				nil, {Location: to.Ptr("CanadaCentral")},
			}},
			offered: true,
		},
		"listed by the region's display name": {
			sku:     armcompute.ResourceSKU{Locations: []*string{nil, to.Ptr("Canada Central")}},
			offered: true,
		},
		"listed for another region": {
			sku: armcompute.ResourceSKU{
				Locations:    []*string{to.Ptr("eastus")},
				LocationInfo: []*armcompute.ResourceSKULocationInfo{{Location: to.Ptr("eastus")}},
			},
		},
		"restricted with no type or reason": {
			sku: armcompute.ResourceSKU{
				Locations:    []*string{to.Ptr(region)},
				Restrictions: []*armcompute.ResourceSKURestrictions{nil, {Values: []*string{to.Ptr(region)}}},
			},
			offered:     true,
			restriction: []string{"restricted"},
		},
		"restricted by the subscription's offer": {
			sku: armcompute.ResourceSKU{
				Locations: []*string{to.Ptr(region)},
				Restrictions: []*armcompute.ResourceSKURestrictions{{
					Type:            to.Ptr(armcompute.ResourceSKURestrictionsTypeLocation),
					RestrictionInfo: &armcompute.ResourceSKURestrictionInfo{Locations: []*string{to.Ptr(region)}},
					ReasonCode:      to.Ptr(armcompute.ResourceSKURestrictionsReasonCodeQuotaID),
				}},
			},
			offered:     true,
			restriction: []string{"QuotaId"},
		},
		"restricted in another region": {
			sku: armcompute.ResourceSKU{
				Locations: []*string{to.Ptr(region)},
				Restrictions: []*armcompute.ResourceSKURestrictions{{
					Type:   to.Ptr(armcompute.ResourceSKURestrictionsTypeLocation),
					Values: []*string{to.Ptr("eastus")},
				}},
			},
			offered: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := skuOfferedIn(&tc.sku, region); got != tc.offered {
				t.Errorf("skuOfferedIn = %v, want %v", got, tc.offered)
			}

			if got := restrictionsIn(&tc.sku, region); !slices.Equal(got, tc.restriction) {
				t.Errorf("restrictionsIn = %v, want %v", got, tc.restriction)
			}
		})
	}
}
