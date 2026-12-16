package azure

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
)

func TestImageFor(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		cfg     Config
		want    string
		wantErr string
	}{
		"none given":           {cfg: Config{}, want: DefaultImage},
		"one given":            {cfg: Config{Image: armImage, ImageSet: true}, want: armImage},
		"one defaulted":        {cfg: Config{Image: olderImage}, want: olderImage},
		"an empty one given":   {cfg: Config{ImageSet: true}, wantErr: "--azure-image must not be empty"},
		"a path":               {cfg: Config{Image: "../Images/x", ImageSet: true}, wantErr: "is not the name"},
		"a version":            {cfg: Config{Image: DefaultImage + "/Versions/1", ImageSet: true}, wantErr: "is not the name"},
		"a leading dash":       {cfg: Config{Image: "-x64", ImageSet: true}, wantErr: "is not the name"},
		"a name with a space":  {cfg: Config{Image: "Fedora Cloud", ImageSet: true}, wantErr: "is not the name"},
		"a name too long":      {cfg: Config{Image: strings.Repeat("a", 81), ImageSet: true}, wantErr: "is not the name"},
		"the longest name":     {cfg: Config{Image: strings.Repeat("a", 80), ImageSet: true}, want: strings.Repeat("a", 80)},
		"dots and underscores": {cfg: Config{Image: "Fedora_Cloud.45", ImageSet: true}, want: "Fedora_Cloud.45"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := imageFor(&tc.cfg)

			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("imageFor = %q, %v; want an error mentioning %q", got, err, tc.wantErr)
				}

				return
			}

			if err != nil || got != tc.want {
				t.Errorf("imageFor = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

// TestFit covers what a VM of a size boots with, from an image, as their
// SKU and gallery image say, whatever the case they say it in.
func TestFit(t *testing.T) {
	t.Parallel()

	v6 := &sizeSpec{arch: "x64", generations: []string{"V2"}, diskControllers: []string{"NVMe"}, accelNet: true}
	fedora := &galleryImage{
		name: DefaultImage, arch: "x64", generation: "V2", diskControllers: []string{"SCSI", "NVMe"}, accelNet: true,
	}

	with := func(img galleryImage, change func(*galleryImage)) *galleryImage {
		change(&img)
		return &img
	}

	sized := func(size sizeSpec, change func(*sizeSpec)) *sizeSpec {
		change(&size)
		return &size
	}

	for name, tc := range map[string]struct {
		size           *sizeSpec
		img            *galleryImage
		wantController armcompute.DiskControllerTypes
		wantAccelNet   bool
		wantErr        string
	}{
		"a v6 size and a Fedora image": {
			size: v6, img: fedora, wantController: armcompute.DiskControllerTypesNVMe, wantAccelNet: true,
		},
		"a size with SCSI alone": {
			size: sized(*v6, func(s *sizeSpec) { s.diskControllers = []string{"SCSI"} }), img: fedora, wantAccelNet: true,
		},
		"a size with both controllers": {
			size: sized(*v6, func(s *sizeSpec) { s.diskControllers = []string{"SCSI", "NVMe"} }), img: fedora,
			wantController: armcompute.DiskControllerTypesNVMe, wantAccelNet: true,
		},
		"an image with SCSI alone, on a size with both": {
			size: sized(*v6, func(s *sizeSpec) { s.diskControllers = []string{"SCSI", "NVMe"} }),
			img:  with(*fedora, func(i *galleryImage) { i.diskControllers = []string{"SCSI"} }), wantAccelNet: true,
		},
		"an image with SCSI alone, on a size with NVMe alone": {
			size: v6, img: with(*fedora, func(i *galleryImage) { i.diskControllers = []string{"SCSI"} }),
			wantErr: "has NVMe disk controllers",
		},
		"an image with NVMe alone, on a size with SCSI alone": {
			size:    sized(*v6, func(s *sizeSpec) { s.diskControllers = []string{"SCSI"} }),
			img:     with(*fedora, func(i *galleryImage) { i.diskControllers = []string{"NVMe"} }),
			wantErr: "has drivers for NVMe",
		},
		"names in another case": {
			size: sized(*v6, func(s *sizeSpec) { s.arch, s.generations, s.diskControllers = "X64", []string{"v2"}, []string{"nvme"} }),
			img:  fedora, wantController: armcompute.DiskControllerTypesNVMe, wantAccelNet: true,
		},
		"an Arm64 size and an x64 image": {
			size: sized(*v6, func(s *sizeSpec) { s.arch = "Arm64" }), img: fedora, wantErr: "same architecture",
		},
		"an x64 size and an Arm64 image": {
			size: v6, img: with(*fedora, func(i *galleryImage) { i.arch = "Arm64" }), wantErr: "built for Arm64",
		},
		"an Arm64 size and an Arm64 image": {
			size:           sized(*v6, func(s *sizeSpec) { s.arch = "Arm64" }),
			img:            with(*fedora, func(i *galleryImage) { i.arch = "Arm64" }),
			wantController: armcompute.DiskControllerTypesNVMe, wantAccelNet: true,
		},
		"a generation 1 size and a generation 2 image": {
			size: sized(*v6, func(s *sizeSpec) { s.generations = []string{"V1"} }), img: fedora,
			wantErr: "Hyper-V generation V1",
		},
		"a size of both generations": {
			size: sized(*v6, func(s *sizeSpec) { s.generations = []string{"V1", "V2"} }), img: fedora,
			wantController: armcompute.DiskControllerTypesNVMe, wantAccelNet: true,
		},
		"a size whose SKU names no generation": {
			size: sized(*v6, func(s *sizeSpec) { s.generations = nil }), img: fedora,
			wantController: armcompute.DiskControllerTypesNVMe, wantAccelNet: true,
		},
		"a size without accelerated networking": {
			size: sized(*v6, func(s *sizeSpec) { s.accelNet = false }), img: fedora,
			wantController: armcompute.DiskControllerTypesNVMe,
		},
		"an image without accelerated networking": {
			size: v6, img: with(*fedora, func(i *galleryImage) { i.accelNet = false }),
			wantController: armcompute.DiskControllerTypesNVMe,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			controller, accelNet, err := fit("Standard_X", tc.size, tc.img)

			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("fit = %q, %v, %v; want an error mentioning %q", controller, accelNet, err, tc.wantErr)
				}

				return
			}

			if err != nil || controller != tc.wantController || accelNet != tc.wantAccelNet {
				t.Errorf("fit = %q, %v, %v; want %q, %v", controller, accelNet, err, tc.wantController, tc.wantAccelNet)
			}
		})
	}
}

// TestUp_FitsTheVMToItsSizeAndImage covers a box created with a size and an
// image Azure would refuse together only once it creates the VM, after
// every other resource of the box: they are checked before anything is
// created. The VM gets the disk controller both have, NVMe where they can,
// and its NIC accelerated networking where both support it.
func TestUp_FitsTheVMToItsSizeAndImage(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		size, image string

		// imageSet gives the image explicitly, even an empty one.
		imageSet bool

		failLookup bool

		wantController armcompute.DiskControllerTypes
		wantAccelNet   bool
		wantErr        string
	}{
		"the defaults": {
			size: DefaultVMSize, wantController: armcompute.DiskControllerTypesNVMe, wantAccelNet: true,
		},
		"an image in another case": {
			size: DefaultVMSize, image: strings.ToLower(DefaultImage), imageSet: true,
			wantController: armcompute.DiskControllerTypesNVMe, wantAccelNet: true,
		},
		"a size with SCSI alone":                {size: scsiVMSize, wantAccelNet: true},
		"a size without accelerated networking": {size: gen1VMSize, image: bareImage, imageSet: true},
		"an Arm64 size and image": {
			size: armVMSize, image: armImage, imageSet: true,
			wantController: armcompute.DiskControllerTypesNVMe, wantAccelNet: true,
		},
		"an image with SCSI alone, on a size with SCSI alone": {
			size: scsiVMSize, image: scsiImage, imageSet: true,
		},
		"an Arm64 size and an x64 image":       {size: armVMSize, wantErr: "same architecture"},
		"an x64 size and an Arm64 image":       {size: DefaultVMSize, image: armImage, imageSet: true, wantErr: "same architecture"},
		"a generation 1 size":                  {size: gen1VMSize, wantErr: "Hyper-V generation V1"},
		"an image with SCSI alone, on NVMe":    {size: DefaultVMSize, image: scsiImage, imageSet: true, wantErr: "disk controllers"},
		"an image that says nothing of itself": {size: scsiVMSize, image: bareImage, imageSet: true},
		"an image the gallery does not have": {
			size: DefaultVMSize, image: "Fedora-Cloud-99-x64", imageSet: true,
			wantErr: `image "Fedora-Cloud-99-x64" is not in the Fedora project's community gallery in canadacentral`,
		},
		"an image that is not a name": {
			size: DefaultVMSize, image: "../x", imageSet: true, wantErr: "is not the name of an image",
		},
		"an empty image": {size: DefaultVMSize, imageSet: true, wantErr: "--azure-image must not be empty"},
		"the image cannot be looked up": {
			size: DefaultVMSize, failLookup: true, wantErr: "InjectedFailure",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p, f := newTestProvider(t)

			if tc.failLookup {
				f.failOn("CommunityGalleryImagesClient.Get", http.StatusForbidden)
			}

			req := createRequest("mybox")
			req.Config = &Config{
				VMSize: tc.size, VMSizeSet: true, Location: DefaultLocation, SubscriptionID: testSubscription,
				Image: tc.image, ImageSet: tc.imageSet,
			}

			err := p.Up(context.Background(), req)

			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Up error = %v, want one mentioning %q", err, tc.wantErr)
				}

				if f.writeCount() != 0 {
					t.Errorf("Up changed something in Azure before refusing the size and image: %v", f.callsSince(0))
				}

				return
			}

			if err != nil {
				t.Fatalf("Up: %v", err)
			}

			rg, vmName := where(req.Box)
			vm := f.model(t, rg, vmName)
			storage := vm.Properties.StorageProfile

			wantNIC := armID(rg, "Microsoft.Network/networkInterfaces", resourceName)
			if net := vm.Properties.NetworkProfile; net == nil || len(net.NetworkInterfaces) != 1 ||
				net.NetworkInterfaces[0] == nil || deref(net.NetworkInterfaces[0].ID) != wantNIC {
				t.Errorf("VM should attach the NIC created for this box: %s", wantNIC)
			}

			var controller armcompute.DiskControllerTypes
			if storage.DiskControllerType != nil {
				controller = *storage.DiskControllerType
			}

			if controller != tc.wantController {
				t.Errorf("VM disk controller = %q, want %q", controller, tc.wantController)
			}

			if got := f.nicAccelNet(t, rg); got != tc.wantAccelNet {
				t.Errorf("NIC accelerated networking = %v, want %v", got, tc.wantAccelNet)
			}

			image := tc.image
			if !tc.imageSet {
				image = DefaultImage
			}

			if got := deref(storage.ImageReference.CommunityGalleryImageID); got != imageID(image) || req.Box.Image != image {
				t.Errorf("VM image = %q, recorded as %q; want %q", got, req.Box.Image, imageID(image))
			}
		})
	}
}
