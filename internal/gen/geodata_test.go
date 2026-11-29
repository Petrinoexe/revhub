package gen

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestReadGeoCategories(t *testing.T) {
	path := filepath.Join(t.TempDir(), "geoip.dat")
	// A list entry with country_code=RU and an additional length-delimited
	// field, then an entry with country_code=CN.
	data := []byte{10, 7, 10, 2, 'R', 'U', 18, 1, 0, 10, 4, 10, 2, 'C', 'N'}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if got := readGeoCategories(path); !reflect.DeepEqual(got, []string{"ru", "cn"}) {
		t.Fatalf("категории из базы: %v", got)
	}
}
