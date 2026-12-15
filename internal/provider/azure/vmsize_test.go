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

// TestSizeOfSKU covers what a SKU says a VM size runs, as Azure may write
// it: lists with or without spaces, names in any case, and capabilities the
// SKU does not have, which take Azure's defaults.
func TestSizeOfSKU(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		caps []*armcompute.ResourceSKUCapabilities
		want sizeSpec
	}{
		"a v6 size": {
			caps: v6Capabilities(),
			want: sizeSpec{arch: "x64", generations: []string{"V2"}, diskControllers: []string{"NVMe"}, accelNet: true},
		},
		"lists, with and without spaces": {
			caps: capabilities(capGenerations, "V1,V2", capDiskControllers, "SCSI, NVMe"),
			want: sizeSpec{arch: "x64", generations: []string{"V1", "V2"}, diskControllers: []string{"SCSI", "NVMe"}},
		},
		"names in another case": {
			caps: capabilities("cpuarchitecturetype", "Arm64", "ACCELERATEDNETWORKINGENABLED", "true"),
			want: sizeSpec{arch: "Arm64", diskControllers: []string{"SCSI"}, accelNet: true},
		},
		"no capabilities": {
			want: sizeSpec{arch: "x64", diskControllers: []string{"SCSI"}},
		},
		"capabilities without names or values": {
			caps: []*armcompute.ResourceSKUCapabilities{nil, {Name: to.Ptr(capArch)}, {Value: to.Ptr("Arm64")}},
			want: sizeSpec{arch: "x64", diskControllers: []string{"SCSI"}},
		},
		"empty lists": {
			caps: capabilities(capGenerations, " , ", capDiskControllers, ""),
			want: sizeSpec{arch: "x64", diskControllers: []string{"SCSI"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := sizeOfSKU(&armcompute.ResourceSKU{Capabilities: tc.caps})

			if got.arch != tc.want.arch || !slices.Equal(got.generations, tc.want.generations) ||
				!slices.Equal(got.diskControllers, tc.want.diskControllers) || got.accelNet != tc.want.accelNet {
				t.Errorf("sizeOfSKU = %+v, want %+v", *got, tc.want)
			}
		})
	}
}
