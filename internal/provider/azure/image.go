package azure

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
)

// fedoraGalleryName is the public name of the Fedora project's community
// gallery, which every box's image is from.
const fedoraGalleryName = "Fedora-5e266ba4-2250-406d-adad-5d73860d958f"

// fedoraGallery is the ID of the Fedora project's community gallery.
const fedoraGallery = "/CommunityGalleries/" + fedoraGalleryName

// The features of a gallery image that say what VMs can boot from it.
const (
	featureDiskControllers = "DiskControllerTypes"
	featureAccelNet        = "IsAcceleratedNetworkSupported"
)

// imageNamePattern matches the name of an image in a gallery: letters,
// digits, '.', '_' and '-', starting with a letter or digit. A name is part
// of the image's ID, so nothing else is taken.
var imageNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$`)

// imageFor returns the name of the image to create the VM of a box with
// cfg: the one --azure-image gives, or the default. Unlike the VM's size,
// the image is not recorded: a rebuild picks up a newer default.
func imageFor(cfg *Config) (string, error) {
	image := cfg.Image
	if image == "" && !cfg.ImageSet {
		image = DefaultImage
	}

	switch {
	case image == "":
		return "", fmt.Errorf("--azure-image must not be empty")
	case !imageNamePattern.MatchString(image):
		return "", fmt.Errorf("--azure-image %q is not the name of an image in a gallery", image)
	}

	return image, nil
}

// imageID returns the ID of the latest version of image in the Fedora
// project's community gallery.
func imageID(image string) string {
	return fedoraGallery + "/Images/" + image + "/Versions/latest"
}

// galleryImage is what an image in a community gallery says of the VMs that
// can boot from it.
type galleryImage struct {
	name string

	// arch is the CPU architecture it is built for: "x64" or "Arm64".
	arch string

	// generation is the Hyper-V generation of the VMs it boots: "V1" or
	// "V2".
	generation string

	// diskControllers are the disk controllers it has drivers for: "SCSI",
	// "NVMe", or both.
	diskControllers []string

	// accelNet is whether it supports accelerated networking.
	accelNet bool
}

// lookUpImage reads the image name in the Fedora project's community gallery,
// as Azure offers it in region. What the image does not say is Azure's
// default: x64, Hyper-V generation 1, SCSI, and no accelerated networking.
func lookUpImage(ctx context.Context, c *clients, name, region string) (*galleryImage, error) {
	resp, err := c.images.Get(ctx, region, fedoraGalleryName, name, nil)

	switch {
	case isNotFound(err):
		return nil, fmt.Errorf("image %q is not in the Fedora project's community gallery in %s (--azure-image); "+
			"'az sig image-definition list-community --public-gallery-name %s --location %s --query [].name' "+
			"lists the images there", name, region, fedoraGalleryName, region)
	case err != nil:
		return nil, fmt.Errorf("looking up image %q in the Fedora project's community gallery: %w", name, err)
	}

	img := &galleryImage{
		name:       name,
		arch:       string(armcompute.ArchitectureX64),
		generation: string(armcompute.HyperVGenerationV1),
	}

	if p := resp.Properties; p != nil {
		if p.Architecture != nil && *p.Architecture != "" {
			img.arch = string(*p.Architecture)
		}

		if p.HyperVGeneration != nil && *p.HyperVGeneration != "" {
			img.generation = string(*p.HyperVGeneration)
		}

		for _, f := range p.Features {
			if f == nil || f.Name == nil || f.Value == nil {
				continue
			}

			switch {
			case strings.EqualFold(*f.Name, featureDiskControllers):
				img.diskControllers = listOf(*f.Value)
			case strings.EqualFold(*f.Name, featureAccelNet):
				img.accelNet = strings.EqualFold(*f.Value, "true")
			}
		}
	}

	if len(img.diskControllers) == 0 {
		img.diskControllers = []string{string(armcompute.DiskControllerTypesSCSI)}
	}

	return img, nil
}

// fit checks that a VM of the size sizeName, which runs size, can boot img,
// and returns what to create it with: the disk controller to give it, and
// whether its NIC has accelerated networking. Azure checks neither the
// architecture, the generation nor the disk controller until it creates the
// VM, which comes after every other resource of the box.
//
// The controller is NVMe where both the size and the image have it, and
// otherwise "", which leaves Azure's default, SCSI: a size that has NVMe
// alone, as the v6 sizes do, does not boot with SCSI, which Azure gives a VM
// whose controller is not set.
func fit(sizeName string, size *sizeSpec, img *galleryImage) (armcompute.DiskControllerTypes, bool, error) {
	nvme, scsi := string(armcompute.DiskControllerTypesNVMe), string(armcompute.DiskControllerTypesSCSI)

	if !strings.EqualFold(size.arch, img.arch) {
		return "", false, fmt.Errorf("VM size %q runs %s VMs, and image %q is built for %s; choose a size and an "+
			"image of the same architecture with --azure-vm-size and --azure-image", sizeName, size.arch, img.name,
			img.arch)
	}

	if len(size.generations) > 0 && !containsFold(size.generations, img.generation) {
		return "", false, fmt.Errorf("VM size %q runs Hyper-V generation %s VMs, and image %q boots generation %s "+
			"VMs; choose another with --azure-vm-size or --azure-image", sizeName,
			strings.Join(size.generations, ", "), img.name, img.generation)
	}

	var controller armcompute.DiskControllerTypes

	switch {
	case containsFold(size.diskControllers, nvme) && containsFold(img.diskControllers, nvme):
		controller = armcompute.DiskControllerTypesNVMe
	case !containsFold(size.diskControllers, scsi) || !containsFold(img.diskControllers, scsi):
		return "", false, fmt.Errorf("VM size %q has %s disk controllers, and image %q has drivers for %s; choose "+
			"another with --azure-vm-size or --azure-image", sizeName, strings.Join(size.diskControllers, " and "),
			img.name, strings.Join(img.diskControllers, " and "))
	}

	return controller, size.accelNet && img.accelNet, nil
}
