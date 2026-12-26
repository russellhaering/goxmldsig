package etreeutils

import (
	"slices"
	"strings"

	"github.com/beevik/etree"
)

// RemoveComments removes all comments which are direct children of el.
//
// Removing a child shifts all of its later siblings, so removing comments one at
// a time from the front is quadratic. Instead detach everything from the end,
// then add back what we want to keep.
func RemoveComments(el *etree.Element) {
	isComment := func(t etree.Token) bool {
		_, ok := t.(*etree.Comment)
		return ok
	}

	first := slices.IndexFunc(el.Child, isComment)
	if first == -1 {
		return
	}

	tail := slices.Clone(el.Child[first:])
	for i := len(el.Child) - 1; i >= first; i-- {
		el.RemoveChildAt(i)
	}

	for _, child := range tail {
		if !isComment(child) {
			el.AddChild(child)
		}
	}
}

// TransformExcC14n transforms the passed element into xml-exc-c14n form.
func TransformExcC14n(el *etree.Element, inclusiveNamespacesPrefixList string, comments bool) error {
	prefixes := strings.Fields(inclusiveNamespacesPrefixList)
	prefixSet := make(map[string]struct{}, len(prefixes))

	for _, prefix := range prefixes {
		prefixSet[prefix] = struct{}{}
	}

	ctx := NewDefaultNSContext()
	err := transformExcC14n(ctx, ctx, el, prefixSet, comments)
	if err != nil {
		return err
	}

	return nil
}

func transformExcC14n(ctx, declared NSContext, el *etree.Element, inclusiveNamespaces map[string]struct{}, comments bool) error {
	scope, err := ctx.SubContext(el)
	if err != nil {
		return err
	}

	visiblyUtilizedPrefixes := map[string]struct{}{
		el.Space: {},
	}

	filteredAttrs := []etree.Attr{}

	// Filter out all namespace declarations
	for _, attr := range el.Attr {
		switch {
		case attr.Space == xmlnsPrefix:
			if _, ok := inclusiveNamespaces[attr.Key]; ok {
				visiblyUtilizedPrefixes[attr.Key] = struct{}{}
			}

		case attr.Space == defaultPrefix && attr.Key == xmlnsPrefix:
			if _, ok := inclusiveNamespaces[defaultPrefix]; ok {
				visiblyUtilizedPrefixes[defaultPrefix] = struct{}{}
			}

		default:
			if attr.Space != defaultPrefix {
				visiblyUtilizedPrefixes[attr.Space] = struct{}{}
			}

			filteredAttrs = append(filteredAttrs, attr)
		}
	}

	el.Attr = filteredAttrs

	// The declared context is shared with our parent until we add to it.
	copied := false

	// Declare all visibly utilized prefixes that are in-scope but haven't
	// been declared in the canonicalized form yet. These might have been
	// declared on this element but then filtered out above, or they might
	// have been declared on an ancestor (before canonicalization) which
	// didn't visibly utilize and thus had them removed.
	for prefix := range visiblyUtilizedPrefixes {
		// Skip redundant declarations - they have to already have the same
		// value.
		if declaredNamespace, ok := declared.prefixes[prefix]; ok {
			if value, ok := scope.prefixes[prefix]; ok && declaredNamespace == value {
				continue
			}
		}

		namespace, err := scope.LookupPrefix(prefix)
		if err != nil {
			return err
		}

		if !copied {
			declared = declared.Copy()
			copied = true
		}

		el.Attr = append(el.Attr, declared.declare(prefix, namespace))
	}

	SortAttrs(el.Attr)

	if !comments {
		RemoveComments(el)
	}

	// Transform child elements
	for _, child := range el.ChildElements() {
		err := transformExcC14n(scope, declared, child, inclusiveNamespaces, comments)
		if err != nil {
			return err
		}
	}

	return nil
}
