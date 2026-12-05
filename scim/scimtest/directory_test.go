package scimtest

import (
	"testing"

	"github.com/djylb/idpx/scim"
)

func TestMemoryDirectory(t *testing.T) {
	TestDirectory(t, func(*testing.T) scim.Directory { return &Directory{PageSize: 2} })
	TestDirectory(t, func(*testing.T) scim.Directory { return new(Directory) })
}
