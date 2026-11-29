package gen

import (
	"encoding/binary"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

// GeoCategories returns route selectors for the assets installed on this panel
// node. Common categories are also selectable before the first deployment.
func GeoCategories() (domains, ips []string) {
	ips = []string{"geoip:ru", "geoip:ru-blocked", "geoip:private"}
	dirs := []string{xrayAssetDir, os.Getenv("XRAY_LOCATION_ASSET")}
	if bin, err := exec.LookPath("xray"); err == nil {
		if resolved, err := filepath.EvalSymlinks(bin); err == nil {
			bin = resolved
		}
		dirs = append(dirs, filepath.Dir(bin))
	}
	dirs = append(dirs, "/usr/local/bin", "/usr/local/share/xray", "/usr/share/xray", "/opt/share/xray")
	for _, category := range installedGeoCategories(dirs, "geosite.dat") {
		domains = append(domains, "geosite:"+category)
	}
	if len(domains) == 0 {
		domains = []string{"geosite:category-ru", "geosite:google", "geosite:youtube", "geosite:category-ads-all"}
	}
	for _, category := range installedGeoCategories(dirs, "geoip.dat") {
		ips = append(ips, "geoip:"+category)
	}

	slices.Sort(domains)
	slices.Sort(ips)
	return slices.Compact(domains), slices.Compact(ips)
}

func installedGeoCategories(dirs []string, file string) []string {
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		if tags := readGeoCategories(filepath.Join(dir, file)); len(tags) > 0 {
			return tags
		}
	}
	return nil
}

func readGeoCategories(path string) []string {
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()

	// A GeoIP/GeoSite file is a protobuf list of length-delimited entries.
	// The first field of each published entry is its category (country_code).
	data, err := io.ReadAll(io.LimitReader(file, 64<<20))
	if err != nil {
		return nil
	}
	var tags []string
	for len(data) > 0 && data[0] == 0x0a {
		size, n := binary.Uvarint(data[1:])
		if n <= 0 || size > uint64(len(data)-1-n) {
			break
		}
		start, end := 1+n, 1+n+int(size)
		entry := data[start:end]
		data = data[end:]
		if len(entry) == 0 || entry[0] != 0x0a {
			continue
		}
		size, n = binary.Uvarint(entry[1:])
		if n <= 0 || size == 0 || size > 128 || size > uint64(len(entry)-1-n) {
			continue
		}
		tag := strings.ToLower(string(entry[1+n : 1+n+int(size)]))
		if !strings.ContainsFunc(tag, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.')
		}) {
			tags = append(tags, tag)
		}
	}
	return tags
}
