package dsig

import (
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/russellhaering/goxmldsig/etreeutils"
	"github.com/stretchr/testify/require"
)

func TestInclusiveCanonicalization(t *testing.T) {
	// Declarations made by one subtree must not affect its siblings.
	const doc = `<a xmlns="0" xmlns:p="1"><b xmlns:p="2" xmlns="0"><p:x xmlns:p="2"/></b><!--c--><c xmlns:p="2"/><d xmlns:p="1" xmlns=""/></a>`
	const want = `<a xmlns="0" xmlns:p="1"><b xmlns:p="2"><p:x></p:x></b><c xmlns:p="2"></c><d xmlns=""></d></a>`

	for _, c := range []Canonicalizer{MakeC14N11Canonicalizer(), MakeC14N10RecCanonicalizer()} {
		el := etree.NewDocument()
		require.NoError(t, el.ReadFromString(doc))

		got, err := c.Canonicalize(el.Root())
		require.NoError(t, err)
		require.Equal(t, want, string(got))

		unchanged, err := el.WriteToString()
		require.NoError(t, err)
		require.Equal(t, doc, unchanged, "input must not be modified")
	}
}

func TestC14N10InheritedAttributes(t *testing.T) {
	for _, tc := range []struct{ doc, want string }{
		{`<a xmlns="0"><c xmlns="1"/></a>`, `<c xmlns="1"></c>`},
		{`<a xmlns:p="0"><p:c xmlns:p="1"/></a>`, `<p:c xmlns:p="1"></p:c>`},
		{`<a xmlns="0"><c xmlns=""/></a>`, `<c></c>`},
		{`<a xml:lang="en"><c xml:lang="de"/></a>`, `<c xml:lang="de"></c>`},
		{`<a xmlns="0" xmlns:p="1" xml:lang="en"><c/></a>`, `<c xmlns="0" xmlns:p="1" xml:lang="en"></c>`},
	} {
		doc := etree.NewDocument()
		require.NoError(t, doc.ReadFromString(tc.doc))

		got, err := MakeC14N10RecCanonicalizer().Canonicalize(doc.Root().ChildElements()[0])
		require.NoError(t, err)
		require.Equal(t, tc.want, string(got))
	}
}

func TestCanonicalPrepAllocationIsLinearInDepth(t *testing.T) {
	allocs := func(depth int) float64 {
		doc := etree.NewDocument()
		require.NoError(t, doc.ReadFromString(strings.Repeat("<a>", depth)+strings.Repeat("</a>", depth)))
		return testing.AllocsPerRun(5, func() { canonicalPrep(doc.Root(), true, false) })
	}

	require.Less(t, allocs(800), 6*allocs(200))
}

// Each of these signatures references another element, so all of them have to be
// examined. That must not cost much, whatever is in scope.
func TestDecoySignaturesAreCheap(t *testing.T) {
	var decls strings.Builder
	for i := 0; i < 15; i++ {
		decls.WriteString(` xmlns:n` + string(rune('a'+i)) + `="` + strings.Repeat("u", 1000) + `"`)
	}

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(`<R xmlns:ds="`+Namespace+`" ID="r"`+decls.String()+`>`+
		strings.Repeat(`<ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="`+string(CanonicalXML10ExclusiveAlgorithmId)+`"/>`+
			`<ds:Reference URI="#other"/></ds:SignedInfo><ds:SignatureValue/></ds:Signature>`, 100)+`</R>`))
	root := doc.Root()
	ctx := NewDefaultValidationContext(&MemoryX509CertificateStore{})

	var err error
	allocated := testing.AllocsPerRun(1, func() { _, err = ctx.Validate(root) })
	require.ErrorIs(t, err, ErrMissingSignature)
	require.Less(t, allocated, 200000.0)

	// More than this in scope is refused outright
	over := etree.NewDocument()
	require.NoError(t, over.ReadFromString(`<R xmlns:ds="`+Namespace+`" ID="r"`+decls.String()+` xmlns:z="`+strings.Repeat("u", 2000)+`"/>`))
	_, err = ctx.Validate(over.Root())
	require.ErrorIs(t, err, etreeutils.ErrNamespaceLimit)
}

func TestSignedInfoNamespaceSizeLimit(t *testing.T) {
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(`<R xmlns:a="`+strings.Repeat("u", 2000)+`" ID="r">`+
		`<ds:Signature xmlns:ds="`+Namespace+`"><ds:SignedInfo>`+strings.Repeat(`<a:x/>`, 300)+
		`<ds:CanonicalizationMethod Algorithm="`+string(CanonicalXML10ExclusiveAlgorithmId)+`"/>`+
		`</ds:SignedInfo><ds:SignatureValue/></ds:Signature></R>`))

	_, err := NewDefaultValidationContext(&MemoryX509CertificateStore{}).Validate(doc.Root())
	require.ErrorIs(t, err, etreeutils.ErrNamespaceLimit)
}
