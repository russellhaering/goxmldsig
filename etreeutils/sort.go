package etreeutils

import (
	"sort"

	"github.com/beevik/etree"
)

// SortedAttrs provides sorting capabilities, compatible with XML C14N, on top
// of an []etree.Attr.
//
// Resolving namespace prefixes requires scanning all of the attributes on each
// comparison, which makes sorting quadratic. Use SortAttrs for untrusted input.
type SortedAttrs []etree.Attr

func (a SortedAttrs) Len() int {
	return len(a)
}

func (a SortedAttrs) Swap(i, j int) {
	a[i], a[j] = a[j], a[i]
}

func (a SortedAttrs) Less(i, j int) bool {
	return lessAttr(a[i], a[j], func(prefix string) string {
		for _, attr := range a {
			if attr.Space == xmlnsPrefix && attr.Key == prefix {
				return attr.Value
			}
		}
		return ""
	})
}

// SortAttrs sorts attributes in place into XML C14N order. It produces the same
// order as SortedAttrs, but resolves each namespace prefix only once.
func SortAttrs(attrs []etree.Attr) {
	namespaces := map[string]string{}
	for _, attr := range attrs {
		if attr.Space == xmlnsPrefix {
			if _, ok := namespaces[attr.Key]; !ok {
				namespaces[attr.Key] = attr.Value
			}
		}
	}

	sort.Sort(&attrSorter{attrs: attrs, namespaces: namespaces})
}

type attrSorter struct {
	attrs      []etree.Attr
	namespaces map[string]string
}

func (s *attrSorter) Len() int {
	return len(s.attrs)
}

func (s *attrSorter) Swap(i, j int) {
	s.attrs[i], s.attrs[j] = s.attrs[j], s.attrs[i]
}

func (s *attrSorter) Less(i, j int) bool {
	return lessAttr(s.attrs[i], s.attrs[j], func(prefix string) string {
		return s.namespaces[prefix]
	})
}

// lessAttr reports whether x sorts before y. The passed function resolves a
// prefix to the namespace it is declared as on the same element, if any.
func lessAttr(x, y etree.Attr, namespace func(string) string) bool {
	// This is the best reference I've found on sort order:
	// http://dst.lbl.gov/~ksb/Scratch/XMLC14N.html

	// If attr y is a default namespace declaration, attr x may
	// not be strictly "less" than it.
	if y.Space == defaultPrefix && y.Key == xmlnsPrefix {
		return false
	}

	// Otherwise, if attr x is a default namespace declaration, it
	// must be less than anything else.
	if x.Space == defaultPrefix && x.Key == xmlnsPrefix {
		return true
	}

	// Next, namespace prefix declarations, sorted by prefix, come before
	// anythign else.
	if x.Space == xmlnsPrefix {
		if y.Space == xmlnsPrefix {
			return x.Key < y.Key
		}
		return true
	}

	if y.Space == xmlnsPrefix {
		return false
	}

	// Then come unprefixed attributes, sorted by key.
	if x.Space == defaultPrefix {
		if y.Space == defaultPrefix {
			return x.Key < y.Key
		}
		return true
	}

	if y.Space == defaultPrefix {
		return false
	}

	// Attributes with the same prefix should be sorted by their keys.
	if x.Space == y.Space {
		return x.Key < y.Key
	}

	// Attributes in the same namespace are sorted by their Namespace URI, not the prefix.
	// NOTE: This implementation is not complete because it does not consider namespace
	// prefixes declared in ancestor elements. A complete solution would ideally use the
	// Attribute.NamespaceURI() method obtain a namespace URI for sorting, but the
	// beevik/etree library needs to be fixed to provide the correct value first.
	if x.Key == y.Key {
		// Sort based on the NS URIs
		return namespace(x.Space) < namespace(y.Space)
	}

	return x.Key < y.Key
}
