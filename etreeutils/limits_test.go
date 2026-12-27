package etreeutils

import (
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/require"
)

func parse(t *testing.T, xml string) *etree.Element {
	t.Helper()
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(xml))
	return doc.Root()
}

func repeat(n int, format string) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteString(strings.ReplaceAll(format, "%", fmt.Sprint(i)))
	}
	return b.String()
}

func TestNamespaceLimits(t *testing.T) {
	visit := func(xml string) error {
		return NSFindIterate(parse(t, xml), "urn:none", "None", func(NSContext, *etree.Element) error { return nil })
	}

	require.NoError(t, visit(`<r`+repeat(200, ` xmlns:p%="u"`)+`><c/></r>`))
	// The same prefix may be redeclared any number of times.
	require.NoError(t, visit(repeat(500, `<a xmlns:p="u%">`)+strings.Repeat(`</a>`, 500)))

	require.ErrorIs(t, visit(`<r`+repeat(300, ` xmlns:p%="u"`)+`/>`), ErrNamespaceLimit)
	require.ErrorIs(t, visit(repeat(300, `<a xmlns:p%="u">`)+strings.Repeat(`</a>`, 300)), ErrNamespaceLimit)
	require.ErrorIs(t, visit(`<r xmlns:p="`+strings.Repeat("u", 20000)+`"/>`), ErrNamespaceLimit)
	require.ErrorIs(t, visit(`<r xmlns="`+strings.Repeat("u", 20000)+`"/>`), ErrNamespaceLimit)

	// The limit on size applies to everything in scope, however it is divided
	// between declarations and elements.
	uri := strings.Repeat("u", 1000)
	require.NoError(t, visit(`<r`+repeat(10, ` xmlns:p%="`+uri+`"`)+`><c/></r>`))
	require.ErrorIs(t, visit(`<r`+repeat(20, ` xmlns:p%="`+uri+`"`)+`><c/></r>`), ErrNamespaceLimit)
	require.ErrorIs(t, visit(repeat(20, `<a xmlns:p%="`+uri+`">`)+strings.Repeat(`</a>`, 20)), ErrNamespaceLimit)
	require.NoError(t, visit(repeat(20, `<a xmlns:p="`+uri+`%">`)+strings.Repeat(`</a>`, 20)))
}

// Exclusive canonicalization repeats a namespace declaration for each sibling
// that uses it, so its output must be bounded separately from its input.
func TestExcC14nNamespaceBudget(t *testing.T) {
	transform := func(xml string) error {
		return TransformExcC14n(parse(t, xml), "", false)
	}

	// Typical of a large SAML attribute statement
	require.NoError(t, transform(`<r xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:vendor="https://schemas.example.com/2026/identity/claims">`+
		strings.Repeat(`<vendor:v xsi:type="string"/>`, 20000)+`</r>`))

	uri := strings.Repeat("u", 1000)
	require.NoError(t, transform(`<r xmlns:p="`+uri+`">`+strings.Repeat(`<p:x/>`, 10)+`</r>`))
	require.ErrorIs(t, transform(`<r xmlns:p="`+uri+`">`+strings.Repeat(`<p:x/>`, 2000)+`</r>`), ErrNamespaceLimit)

	// A declaration which is inherited isn't repeated
	require.NoError(t, transform(`<p:r xmlns:p="`+uri+`">`+strings.Repeat(`<p:x/>`, 2000)+`</p:r>`))
}

func TestSubContextDoesNotModifyParent(t *testing.T) {
	root := parse(t, `<a xmlns:p="1"><b><c xmlns:p="2"/></b></a>`)
	b := root.ChildElements()[0]

	outer, err := NewDefaultNSContext().SubContext(root)
	require.NoError(t, err)
	shared, err := outer.SubContext(b)
	require.NoError(t, err)
	inner, err := shared.SubContext(b.ChildElements()[0])
	require.NoError(t, err)

	for ctx, want := range map[*NSContext]string{&outer: "1", &shared: "1", &inner: "2"} {
		got, err := ctx.LookupPrefix("p")
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
}

// Detaching an element and then traversing into it must not count its
// descendants twice. See https://github.com/russellhaering/goxmldsig/issues/202.
func TestDetachDuringTraversal(t *testing.T) {
	detachAll := func(xml string) error {
		return NSFindIterate(parse(t, xml), "urn:a", "A", func(ctx NSContext, el *etree.Element) error {
			_, err := NSDetatch(ctx, el)
			return err
		})
	}

	require.NoError(t, detachAll(`<r><A xmlns="urn:a">`+strings.Repeat(`<v/>`, 990)+`</A></r>`))
	require.ErrorIs(t, detachAll(`<r><A xmlns="urn:a">`+strings.Repeat(`<v/>`, 1000)+`</A></r>`), ErrTraversalLimit)

	// Nested matches are each copied, and must remain bounded in total.
	nested := strings.Repeat(`<A xmlns="urn:a">`, 100) + strings.Repeat(`<v/>`, 500) + strings.Repeat(`</A>`, 100)
	require.ErrorIs(t, detachAll(nested), ErrTraversalLimit)
}

func TestSortAttrsMatchesSortedAttrs(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for i := 0; i < 500; i++ {
		var attrs []etree.Attr
		for _, p := range r.Perm(6) {
			prefix := fmt.Sprintf("p%d", p)
			attrs = append(attrs,
				etree.Attr{Space: "xmlns", Key: prefix, Value: fmt.Sprintf("u%d", r.Intn(100))},
				etree.Attr{Space: prefix, Key: fmt.Sprintf("k%d", r.Intn(3)), Value: "v"},
				etree.Attr{Key: fmt.Sprintf("a%d", p), Value: "v"})
		}
		r.Shuffle(len(attrs), func(i, j int) { attrs[i], attrs[j] = attrs[j], attrs[i] })

		want := append([]etree.Attr(nil), attrs...)
		sort.Sort(SortedAttrs(want))
		SortAttrs(attrs)
		require.Equal(t, want, attrs)
	}
}

// These would take minutes if quadratic.
func TestLargeInputsAreNotQuadratic(t *testing.T) {
	const n = 100000

	attrs := make([]etree.Attr, 0, 2*n)
	for i := 0; i < n; i++ {
		prefix := fmt.Sprintf("p%d", i)
		attrs = append(attrs,
			etree.Attr{Space: prefix, Key: "x"},
			etree.Attr{Space: "xmlns", Key: prefix, Value: prefix})
	}
	SortAttrs(attrs)

	el := parse(t, `<a>`+strings.Repeat(`<!--c-->`, 3*n)+`<b/></a>`)
	RemoveComments(el)
	require.Len(t, el.Child, 1)
}

func TestRemoveComments(t *testing.T) {
	el := parse(t, `<a>1<b/><!--x-->2<!--y--><c/><!--z--></a>`)
	RemoveComments(el)

	require.Len(t, el.Child, 4)
	for i, child := range el.Child {
		require.Equal(t, i, child.Index())
		require.Same(t, el, child.Parent())
	}
	require.Equal(t, "b", el.ChildElements()[0].Tag)
	require.Equal(t, "c", el.ChildElements()[1].Tag)
}
