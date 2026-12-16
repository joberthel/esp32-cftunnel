// Cross-checks cftunnel's hand-written Cap'n Proto against cloudflared's
// generated bindings. Run from inside a cloudflared checkout:
//
//	cp -r test/verify_go <cloudflared>/cmd/cftverify
//	cd <cloudflared> && go run ./cmd/cftverify <vector-dir>        # decode C output
//	cd <cloudflared> && go run ./cmd/cftverify <vector-dir> gen    # write Go returns for C
package main

import (
	"bytes"
	"fmt"
	"net"
	"os"

	"github.com/google/uuid"
	capnp "zombiezen.com/go/capnproto2"
	rpccapnp "zombiezen.com/go/capnproto2/std/capnp/rpc"

	"github.com/cloudflare/cloudflared/tunnelrpc/proto"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func read(path string) rpccapnp.Message {
	f, err := os.Open(path)
	must(err)
	defer f.Close()
	msg, err := capnp.NewDecoder(f).Decode()
	must(err)
	m, err := rpccapnp.ReadRootMessage(msg)
	must(err)
	return m
}

func decode(dir string) {
	m := read(dir + "/bootstrap.bin")
	b, err := m.Bootstrap()
	must(err)
	fmt.Printf("bootstrap: which=%v qid=%d\n", m.Which(), b.QuestionId())

	m = read(dir + "/finish.bin")
	f, err := m.Finish()
	must(err)
	fmt.Printf("finish: which=%v qid=%d releaseResultCaps=%v\n", m.Which(), f.QuestionId(), f.ReleaseResultCaps())

	for _, name := range []string{"register.bin", "unregister.bin"} {
		m = read(dir + "/" + name)
		c, err := m.Call()
		must(err)
		t, err := c.Target()
		must(err)
		fmt.Printf("%s: which=%v qid=%d iface=%#x(ok=%v) method=%d sendTo=%v target=%v import=%d\n", name, m.Which(),
			c.QuestionId(), c.InterfaceId(), c.InterfaceId() == proto.RegistrationServer_TypeID, c.MethodId(),
			c.SendResultsTo().Which(), t.Which(), t.ImportedCap())
		if name != "register.bin" {
			continue
		}
		p, err := c.Params()
		must(err)
		ptr, err := p.ContentPtr()
		must(err)
		params := proto.RegistrationServer_registerConnection_Params{Struct: ptr.Struct()}
		auth, err := params.Auth()
		must(err)
		acc, _ := auth.AccountTag()
		sec, _ := auth.TunnelSecret()
		tid, _ := params.TunnelId()
		tu, err := uuid.FromBytes(tid)
		must(err)
		opts, err := params.Options()
		must(err)
		cl, err := opts.Client()
		must(err)
		cid, _ := cl.ClientId()
		ver, _ := cl.Version()
		arch, _ := cl.Arch()
		feats, _ := cl.Features()
		ip, _ := opts.OriginLocalIp()
		// Full 16-byte values, compared byte for byte (the C encoder uses these constants in test_capnp.c).
		wantTid := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x47, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00}
		wantCid := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
		if !bytes.Equal(tid, wantTid) || !bytes.Equal(cid, wantCid) {
			fmt.Printf("MISMATCH tunnelId=%x (want %x) clientId=%x (want %x)\n", tid, wantTid, cid, wantCid)
			os.Exit(1)
		}
		fmt.Printf("  tunnelId bytes=%x clientId bytes=%x (match)\n", tid, cid)
		fmt.Printf("  auth: account=%q secret=%q\n", acc, sec)
		fmt.Printf("  tunnelId=%s connIndex=%d\n", tu, params.ConnIndex())
		fmt.Printf("  client: id=%x version=%q arch=%q features=%d\n", cid, ver, arch, feats.Len())
		fmt.Printf("  options: originIP=%s replace=%v compression=%d attempts=%d\n", net.IP(ip), opts.ReplaceExisting(),
			opts.CompressionQuality(), opts.NumPreviousAttempts())
	}

	m = read(dir + "/exception.bin")
	r, err := m.Return()
	must(err)
	ex, err := r.Exception()
	must(err)
	reason, _ := ex.Reason()
	fmt.Printf("exception: which=%v answer=%d type=%v reason=%q\n", r.Which(), r.AnswerId(), ex.Type(), reason)
}

// MultiSegment arenas start empty and grow; small first segments make the
// encoder spill objects into new segments and emit far pointers.
func newMsg() (*capnp.Message, *capnp.Segment) {
	msg, seg, err := capnp.NewMessage(capnp.MultiSegment(nil))
	must(err)
	return msg, seg
}

func write(path string, msg *capnp.Message) {
	f, err := os.Create(path)
	must(err)
	defer f.Close()
	must(capnp.NewEncoder(f).Encode(msg))
}

func newReturn(answer uint32) (*capnp.Message, rpccapnp.Return) {
	msg, seg := newMsg()
	m, err := rpccapnp.NewRootMessage(seg)
	must(err)
	r, err := m.NewReturn()
	must(err)
	r.SetAnswerId(answer)
	return msg, r
}

func gen(dir string) {
	// Bootstrap return: capability in content, capTable[0] = senderHosted(7)
	msg, r := newReturn(0)
	pl, err := r.NewResults()
	must(err)
	must(pl.SetContentPtr(capnp.NewInterface(pl.Segment(), 0).ToPtr()))
	ct, err := pl.NewCapTable(1)
	must(err)
	ct.At(0).SetSenderHosted(7)
	write(dir+"/go_bootstrap_return.bin", msg)

	// registerConnection success
	msg, r = newReturn(1)
	pl, err = r.NewResults()
	must(err)
	res, err := proto.NewRegistrationServer_registerConnection_Results(pl.Segment())
	must(err)
	cr, err := res.NewResult()
	must(err)
	det, err := cr.Result().NewConnectionDetails()
	must(err)
	// Ends in 0x00 on purpose: regression test ensuring Data does not strip a trailing NUL byte.
	u := uuid.MustParse("abcdef01-2345-6789-abcd-ef0123456700")
	fmt.Printf("go_register_ok uuid=%x\n", u[:])
	must(det.SetUuid(u[:]))
	must(det.SetLocationName("fra08"))
	det.SetTunnelIsRemotelyManaged(true)
	must(pl.SetContentPtr(res.ToPtr()))
	write(dir+"/go_register_ok.bin", msg)

	// registerConnection error
	msg, r = newReturn(1)
	pl, err = r.NewResults()
	must(err)
	res, err = proto.NewRegistrationServer_registerConnection_Results(pl.Segment())
	must(err)
	cr, err = res.NewResult()
	must(err)
	ce, err := cr.Result().NewError()
	must(err)
	must(ce.SetCause("Unauthorized: Invalid tunnel secret"))
	ce.SetRetryAfter(5_000_000_000)
	ce.SetShouldRetry(true)
	must(pl.SetContentPtr(res.ToPtr()))
	write(dir+"/go_register_err.bin", msg)

	// exception
	msg, r = newReturn(1)
	ex, err := r.NewException()
	must(err)
	must(ex.SetReason("boom"))
	write(dir+"/go_exception.bin", msg)
	fmt.Println("generated")
}

func main() {
	if len(os.Args) > 2 && os.Args[2] == "gen" {
		gen(os.Args[1])
		return
	}
	decode(os.Args[1])
}
