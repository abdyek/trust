package trust

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// publishedFile reads the file of the published contract in
// testdata/contracts.
func publishedFile(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "contracts", name))
	if err != nil {
		t.Fatalf("os.ReadFile: %v", err)
	}
	return b
}

// TestPublishedContractSignatures verifies the published contracts in
// testdata/contracts against the signatures that the registry key made for
// them, and checks that neither signature is served for another reference,
// another file or another kind of signed file.
func TestPublishedContractSignatures(t *testing.T) {
	page := publishedFile(t, "umono-page-v0.1.toml")
	pageSig := publishedFile(t, "umono-page-v0.1.minisig")
	blog := publishedFile(t, "umono-blog-v0.1.toml")
	blogSig := publishedFile(t, "umono-blog-v0.1.minisig")

	tests := []struct {
		name   string
		kind   string
		verify func(file, sig []byte, ref string) error
		file   []byte
		sig    []byte
		ref    string
		want   string
	}{
		{
			name:   "page contract with its signature",
			kind:   "contract",
			verify: Contract().Verify,
			file:   page,
			sig:    pageSig,
			ref:    "umono/page@v0.1",
		},
		{
			name:   "blog contract with its signature",
			kind:   "contract",
			verify: Contract().Verify,
			file:   blog,
			sig:    blogSig,
			ref:    "umono/blog@v0.1",
		},
		{
			name:   "page signature with the reference of the blog",
			kind:   "contract",
			verify: Contract().Verify,
			file:   page,
			sig:    pageSig,
			ref:    "umono/blog@v0.1",
			want:   "trusted comment must be",
		},
		{
			name:   "page signature with the blog contract",
			kind:   "contract",
			verify: Contract().Verify,
			file:   blog,
			sig:    pageSig,
			ref:    "umono/page@v0.1",
			want:   "signature does not match the file",
		},
		{
			name:   "page signature with another version",
			kind:   "contract",
			verify: Contract().Verify,
			file:   page,
			sig:    pageSig,
			ref:    "umono/page@v0.2",
			want:   "trusted comment must be",
		},
		{
			name:   "page signature checked by the embed verifier",
			kind:   "embed",
			verify: Embed().Verify,
			file:   page,
			sig:    pageSig,
			ref:    "umono/page@v0.1",
			want:   "trusted comment must be",
		},
		{
			name:   "page signature checked by the release verifier",
			kind:   "release",
			verify: Release().Verify,
			file:   page,
			sig:    pageSig,
			ref:    "umono/page@v0.1",
			want:   "key id does not match",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.verify(tc.file, tc.sig, tc.ref)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("verify: %v", err)
				}
				return
			}

			if err == nil {
				t.Fatal("verify: no error")
			}
			if !errors.Is(err, ErrSignature) {
				t.Fatalf("verify: %v, want ErrSignature", err)
			}
			if !strings.HasPrefix(err.Error(), tc.kind+" signature: ") {
				t.Fatalf("verify: %v, want error starting with %q", err, tc.kind+" signature: ")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("verify: %v, want error containing %q", err, tc.want)
			}
		})
	}
}
