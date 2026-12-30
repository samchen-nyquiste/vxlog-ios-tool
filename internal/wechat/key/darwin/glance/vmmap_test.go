package glance

import "testing"

func TestModernHeapLabels(t *testing.T) {
	const input = `==== Writable regions for process 1
REGION TYPE START - END [ VSIZE RSDNT DIRTY SWAP] PRT/MAX SHRMOD PURGE REGION DETAIL
Malloc Small             100000000-100800000 [ 8192K 224K 224K 0K] rw-/rwx SM=PRV DefaultMallocZone
Malloc Nano              200000000-200400000 [ 4096K 16K 16K 0K] rw-/rwx SM=PRV DefaultMallocZone
Malloc Nano metadata     300000000-300008000 [ 32K 16K 16K 0K] rw-/rwx SM=PRV DefaultMallocZone
Malloc Small (empty)     400000000-400800000 [ 8192K 0K 0K 0K] rw-/rwx SM=PRV (empty)
`
	regions, err := LoadVmmap(input)
	if err != nil {
		t.Fatal(err)
	}
	if len(regions) != 4 {
		t.Fatalf("parsed %d regions; want 4", len(regions))
	}
	for _, wide := range []string{"", "1"} {
		t.Setenv("KEYTOOL_WIDE_SCAN", wide)
		if got := MemRegionsFilter(regions); len(got) != 2 {
			t.Fatalf("wide=%q: got %d heap regions", wide, len(got))
		}
	}
}
