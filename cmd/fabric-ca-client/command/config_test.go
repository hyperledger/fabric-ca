/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package command

import (
	"strings"
	"testing"

	"github.com/hyperledger/fabric-ca/lib"
)

func TestProcessAttributes(t *testing.T) {
	// test cases
	positiveAttrs := []string{
		"AttrList=peer,orderer,client,user",
		"AttrListWithECertAttr=peer,orderer,client,user:ecert",
		"AttrTrue=true",
		"AttrTrueWithECertAttr=true:ecert",
		"AttrFalse=false",
		"AttrStar=*",
		"AttrStarWithECertAttr=*:ecert",
	}
	negativeAttrs1 := []string{
		"AttrTrueWithInvalidAttr=true:invalid",
	}
	negativeAttrs2 := []string{
		"AttrTrueWithDuplicateAttrs=true:ecert:ecert",
	}

	clientCfg := lib.ClientConfig{}

	err := processAttributes(positiveAttrs, &clientCfg)
	if err != nil {
		t.Error(err)
	}

	for _, attr := range clientCfg.ID.Attributes {
		switch attr.Name {
		case "AttrList":
			if attr.Value != "peer,orderer,client,user" || attr.ECert != false {
				t.Fatalf("Attr conversion of '%s' failed (value='%s', ecert='%v')",
					attr.Name, attr.Value, attr.ECert)
			}
		case "AttrListWithECertAttr":
			if attr.Value != "peer,orderer,client,user" || attr.ECert != true {
				t.Fatalf("Attr conversion of '%s' failed (value='%s', ecert='%v')",
					attr.Name, attr.Value, attr.ECert)
			}
		case "AttrTrue":
			if attr.Value != "true" || attr.ECert != false {
				t.Fatalf("Attr conversion of '%s' failed (value='%s', ecert='%v')",
					attr.Name, attr.Value, attr.ECert)
			}
		case "AttrTrueWithECertAttr":
			if attr.Value != "true" || attr.ECert != true {
				t.Fatalf("Attr conversion of '%s' failed (value='%s', ecert='%v')",
					attr.Name, attr.Value, attr.ECert)
			}
		case "AttrFalse":
			if attr.Value != "false" || attr.ECert != false {
				t.Fatalf("Attr conversion of '%s' failed (value='%s', ecert='%v')",
					attr.Name, attr.Value, attr.ECert)
			}
		case "AttrStar":
			if attr.Value != "*" || attr.ECert != false {
				t.Fatalf("Attr conversion of '%s' failed (value='%s', ecert='%v')",
					attr.Name, attr.Value, attr.ECert)
			}
		case "AttrStarWithECertAttr":
			if attr.Value != "*" || attr.ECert != true {
				t.Fatalf("Attr conversion of '%s' failed (value='%s', ecert='%v')",
					attr.Name, attr.Value, attr.ECert)
			}
		default:
			t.Fatal("Unknown test case")
		}
	}

	err = processAttributes(negativeAttrs1, &clientCfg)
	if err == nil {
		t.Fatal("Negative test case 1 should have failed")
	}

	err = processAttributes(negativeAttrs2, &clientCfg)
	if err == nil {
		t.Fatal("Negative test case 2 should have failed")
	}
}

func TestProcessCsrNames(t *testing.T) {
	newCmd := func(names ...string) *ClientCmd {
		return &ClientCmd{clientCfg: &lib.ClientConfig{}, cfgCsrNames: names}
	}

	c := newCmd("C=US", "O=Org1", "OU=dept", "E=a@b.c")
	if err := c.processCsrNames(); err != nil {
		t.Fatal(err)
	}
	if got := c.clientCfg.CSR.Names[0].C; got != "US" {
		t.Errorf("C = %q, want US", got)
	}
	if got := c.clientCfg.CSR.Names[2].OU; got != "dept" {
		t.Errorf("OU = %q, want dept", got)
	}
	if got := c.clientCfg.CSR.Names[3].E; got != "a@b.c" {
		t.Errorf("E = %q, want a@b.c", got)
	}

	// Fields of csr.Name that are not strings (OID is a map in cfssl 1.7) must be rejected and must not panic.
	for _, name := range []string{"OID=1.2.3", "Unknown=x"} {
		name := name
		t.Run(name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("processCsrNames panicked: %v", r)
				}
			}()
			err := newCmd(name).processCsrNames()
			if err == nil || !strings.Contains(err.Error(), "Invalid CSR name") {
				t.Errorf("got %v, want an Invalid CSR name error", err)
			}
		})
	}

	if err := newCmd("C").processCsrNames(); err == nil {
		t.Error("expected an error for a name without '='")
	}
}
