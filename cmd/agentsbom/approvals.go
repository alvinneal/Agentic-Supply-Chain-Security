package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/alvinneal/Agentic-Supply-Chain-Security/internal/dialog"
	"github.com/alvinneal/Agentic-Supply-Chain-Security/sbom"
)

var errNotApproved = errors.New("not everything is approved")

func checkApprovals(out io.Writer, rep *sbom.Report, name string, all bool) error {
	a, err := dialog.Read(name)
	if err != nil {
		return err
	}
	open, approved, unsure := 0, 0, 0
	for _, s := range a.Compare(rep) {
		if s.State == "approved" && len(s.Malware) == 0 {
			approved++
			if len(s.Unsure) > 0 {
				unsure++
			}
			if !all {
				continue
			}
		} else {
			open++
		}
		dialog.ShowStatus(out, s, all)
	}
	fmt.Fprintf(out, "%d approved and unchanged, %d new or changed.\n", approved, open)
	if unsure > 0 && !all {
		fmt.Fprintf(out, "%d of the approved ones can only be compared in part; --packages shows why.\n", unsure)
	}
	if open > 0 {
		return errNotApproved
	}
	return nil
}

func approveAll(out io.Writer, rep *sbom.Report, name string, all, checked bool) error {
	if key, err := dialog.TrustedKey(); err != nil {
		return err
	} else if key != nil { // this program starts no others, so it cannot sign
		return errors.New("your approvals are signed: approve with agentguard approve, or agentguard start")
	}
	a, err := dialog.Read(name)
	if err != nil {
		return err
	}
	var open []sbom.Status
	refused := 0
	for _, s := range a.Compare(rep) {
		switch {
		case len(s.Malware) > 0:
			refused++
			dialog.ShowStatus(out, s, all)
		case s.State != "approved":
			open = append(open, s)
		}
	}
	if refused > 0 {
		fmt.Fprintf(out, "%d with known malware left out: that cannot be approved.\n", refused)
	}
	if len(open) == 0 {
		fmt.Fprintln(out, "Nothing to approve.")
		if refused > 0 {
			return errNotApproved
		}
		return nil
	}
	err = dialog.Confirm(fmt.Sprintf("Approve these %d as they are now?", len(open)), func(tty io.Writer) {
		for _, s := range open {
			dialog.ShowStatus(tty, s, all)
		}
		if checked {
			showVulnerabilities(tty, rep, time.Now())
		} else {
			fmt.Fprintln(tty, "Not checked for known malware and vulnerabilities: add --osv for that.")
		}
	})
	if err != nil {
		return err
	}
	if err := a.Approve(open, time.Now()); err != nil {
		return err
	}
	var b bytes.Buffer
	if err := a.Write(&b); err != nil {
		return err
	}
	if err := dialog.Save(name, b.Bytes()); err != nil {
		return err
	}
	fmt.Fprintf(out, "%d approved.\n", len(open))
	return nil
}
