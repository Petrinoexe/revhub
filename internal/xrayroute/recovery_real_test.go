package xrayroute

import (
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A subprocess deliberately exits immediately AFTER a successful real API
// mutation. No response is fabricated, and os.Exit bypasses every defer.
func TestCrashApplyProcess(t *testing.T) {
	if os.Getenv("REVHUB_ROUTING_CRASH_HELPER") != "1" {
		return
	}
	realCLI := XrayCLI{Binary: os.Getenv("REVHUB_ROUTING_CRASH_XRAY")}
	engine := Engine{CLI: realCLI}
	engine.CLI.Run = func(args ...string) ([]byte, error) {
		out, err := realCLI.run(args...)
		if err == nil && len(args) > 1 && args[0] == "api" && args[1] == os.Getenv("REVHUB_ROUTING_CRASH_COMMAND") {
			os.Exit(77)
		}
		return out, err
	}
	candidate, err := os.ReadFile(os.Getenv("REVHUB_ROUTING_CRASH_CANDIDATE"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Apply(os.Getenv("REVHUB_ROUTING_CRASH_CONFIG"), candidate); err != nil {
		t.Fatal(err)
	}
	t.Fatal("crash hook never observed the requested successful real API mutation")
}

func startRecoveryCore(t *testing.T) (string, []byte, []byte, XrayCLI, *exec.Cmd) {
	t.Helper()
	bin, err := exec.LookPath("xray")
	if err != nil {
		t.Skip("real Xray unavailable")
	}
	port := freePort(t)
	previous := mutate(config("direct"), func(c map[string]any) { c["inbounds"].([]any)[0].(map[string]any)["port"] = port })
	candidate := mutate(previous, func(c map[string]any) {
		c["routing"].(map[string]any)["rules"].([]any)[1].(map[string]any)["outboundTag"] = "block"
		p := probeConfig("127.0.0.1")
		p["port"] = freePort(t)
		c["inbounds"] = append(c["inbounds"].([]any), p)
	})
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, previous, 0640); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "run", "-c", path)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	deadline := time.Now().Add(3 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 100*time.Millisecond)
		if err == nil {
			_ = c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("real Xray API did not listen")
		}
		time.Sleep(10 * time.Millisecond)
	}
	return path, previous, candidate, XrayCLI{Binary: bin}, cmd
}
func crashRealApply(t *testing.T, path string, candidate []byte, cli XrayCLI, command string) {
	t.Helper()
	candidatePath := filepath.Join(t.TempDir(), "candidate.json")
	if err := os.WriteFile(candidatePath, candidate, 0600); err != nil {
		t.Fatal(err)
	}
	child := exec.Command(os.Args[0], "-test.run=^TestCrashApplyProcess$")
	child.Env = append(os.Environ(), "REVHUB_ROUTING_CRASH_HELPER=1", "REVHUB_ROUTING_CRASH_XRAY="+cli.Binary, "REVHUB_ROUTING_CRASH_CONFIG="+path, "REVHUB_ROUTING_CRASH_CANDIDATE="+candidatePath, "REVHUB_ROUTING_CRASH_COMMAND="+command)
	out, err := child.CombinedOutput()
	exit, ok := err.(*exec.ExitError)
	if !ok || exit.ExitCode() != 77 {
		t.Fatalf("real crash child exit=%v, output=%s", err, out)
	}
}
func TestRealXrayRecoversProcessExitAfterRuleReplacement(t *testing.T) {
	path, previous, candidate, cli, core := startRecoveryCore(t)
	pid := core.Process.Pid
	crashRealApply(t, path, candidate, cli, "adrules")
	disk, err := os.ReadFile(path)
	if err != nil || string(disk) != string(previous) {
		t.Fatalf("crash did not leave old disk config: %v", err)
	}
	next, _ := decode(candidate)
	server, _ := apiAddress(next)
	if err := cli.verifyRules(server, next); err != nil {
		t.Fatal("real candidate rules were not live before crash recovery", err)
	}
	_, probes, _ := splitProbes(next)
	if err := cli.verifyProbes(server, probes); err != nil {
		t.Fatal("real candidate probes were not live", err)
	}
	t.Logf("confirmed subprocess exit 77: disk=previous, real live rules/probes=candidate; Xray PID=%d", pid)
	journalInfo, err := os.Lstat(path + journalSuffix)
	if err != nil {
		t.Fatal("durable journal missing after crash", err)
	}
	if journalInfo.Mode().Perm() != 0600 || journalInfo.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		t.Fatalf("journal not private/owned: %v", journalInfo.Mode())
	}
	if journal, err := readJournal(path); err != nil || journal == nil || journal.Phase != "probes" {
		t.Fatalf("durable pre-replacement phase missing: %+v %v", journal, err)
	}
	if _, err := (Engine{CLI: cli}).Apply(path, candidate); err != nil {
		t.Fatalf("next Apply did not recover the interrupted transaction: %v", err)
	}
	disk, err = os.ReadFile(path)
	if err != nil || string(disk) != string(candidate) {
		t.Fatalf("recovered candidate was not committed: %v", err)
	}
	if err := cli.verifyRules(server, next); err != nil {
		t.Fatal(err)
	}
	if err := cli.verifyProbes(server, probes); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(pid, 0); err != nil {
		t.Fatal("original Xray PID did not survive", err)
	}
	if _, err := os.Lstat(path + ".revhub-routing.txn"); !os.IsNotExist(err) {
		t.Fatalf("successful recovery left transaction journal: %v", err)
	}
	t.Logf("recovered and verified candidate, original Xray PID=%d, journal removed", pid)
}

func TestRealXrayRecoversPartialProbesThenAppliesLatestRequest(t *testing.T) {
	path, previous, candidate, cli, core := startRecoveryCore(t)
	crashRealApply(t, path, candidate, cli, "adi")
	old, _ := decode(previous)
	server, _ := apiAddress(old)
	if err := cli.verifyRules(server, old); err != nil {
		t.Fatal("rules should still be previous after adi crash", err)
	}
	next, _ := decode(candidate)
	_, newProbes, _ := splitProbes(next)
	if err := cli.verifyProbes(server, newProbes); err != nil {
		t.Fatal("real added probe missing", err)
	}
	latest := mutate(previous, func(c map[string]any) {
		c["routing"].(map[string]any)["rules"].([]any)[1].(map[string]any)["ruleTag"] = "latest-request"
	})
	var replacements [][]ruleTarget
	observed := cli
	observed.Run = func(args ...string) ([]byte, error) {
		out, err := cli.run(args...)
		if err == nil && len(args) > 1 && args[1] == "adrules" {
			rules, err := cli.liveRules(server)
			if err != nil {
				return nil, err
			}
			replacements = append(replacements, rules)
		}
		return out, err
	}
	if _, err := (Engine{CLI: observed}).Apply(path, latest); err != nil {
		t.Fatal("partial transaction recovery", err)
	}
	if len(replacements) != 2 || replacements[0][1].RuleTag != "default" || replacements[1][1].RuleTag != "latest-request" {
		t.Fatalf("did not restore previous then apply latest: %+v", replacements)
	}
	if err := cli.verifyProbes(server, map[string]map[string]any{}); err != nil {
		t.Fatal("orphaned service probe", err)
	}
	disk, _ := os.ReadFile(path)
	if string(disk) != string(latest) {
		t.Fatal("latest candidate not committed")
	}
	if _, err := os.Lstat(path + journalSuffix); !os.IsNotExist(err) {
		t.Fatalf("recovery journal leaked: %v", err)
	}
	if err := syscall.Kill(core.Process.Pid, 0); err != nil {
		t.Fatal(err)
	}
}

func TestRealXrayJournalRejectsUnknownStateWithoutMutation(t *testing.T) {
	for _, scenario := range []string{"foreign disk", "foreign rules", "foreign probe", "journal symlink", "journal public mode", "journal hardlink", "journal core delta", "journal bad phase"} {
		t.Run(scenario, func(t *testing.T) {
			path, previous, candidate, cli, core := startRecoveryCore(t)
			crashRealApply(t, path, candidate, cli, "adrules")
			next, _ := decode(candidate)
			server, _ := apiAddress(next)
			journalPath := path + journalSuffix
			switch scenario {
			case "foreign disk":
				foreign := mutate(previous, func(c map[string]any) { c["log"] = map[string]any{"loglevel": "error"} })
				if err := os.WriteFile(path, foreign, 0640); err != nil {
					t.Fatal(err)
				}
			case "foreign rules":
				foreign := mutate(candidate, func(c map[string]any) {
					c["routing"].(map[string]any)["rules"].([]any)[1].(map[string]any)["ruleTag"] = "foreign-rule"
				})
				p := filepath.Join(t.TempDir(), "foreign.json")
				if err := os.WriteFile(p, foreign, 0600); err != nil {
					t.Fatal(err)
				}
				if err := cli.replace(server, p); err != nil {
					t.Fatal(err)
				}
			case "foreign probe":
				p := probeConfig("127.0.0.1")
				p["tag"] = "revhub-probe:foreign"
				p["port"] = freePort(t)
				data, _ := json.Marshal(map[string]any{"inbounds": []any{p}})
				pfile := filepath.Join(t.TempDir(), "foreign.json")
				if err := os.WriteFile(pfile, data, 0600); err != nil {
					t.Fatal(err)
				}
				if _, err := cli.run("api", "adi", "--server="+server, pfile); err != nil {
					t.Fatal(err)
				}
			case "journal symlink":
				moved := filepath.Join(t.TempDir(), "journal.json")
				if err := os.Rename(journalPath, moved); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(moved, journalPath); err != nil {
					t.Fatal(err)
				}
			case "journal public mode":
				if err := os.Chmod(journalPath, 0644); err != nil {
					t.Fatal(err)
				}
			case "journal hardlink":
				if err := os.Link(journalPath, filepath.Join(t.TempDir(), "journal-link")); err != nil {
					t.Fatal(err)
				}
			case "journal core delta", "journal bad phase":
				j, err := readJournal(path)
				if err != nil {
					t.Fatal(err)
				}
				if scenario == "journal core delta" {
					j.Candidate = mutate(j.Candidate, func(c map[string]any) { c["dns"] = map[string]any{"servers": []string{"1.1.1.1"}} })
				} else {
					j.Phase = "not-our-phase"
				}
				data, _ := json.Marshal(j)
				if err := os.WriteFile(journalPath, data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			diskBefore, _ := os.ReadFile(path)
			journalBefore, _ := os.ReadFile(journalPath)
			rulesBefore, err := cli.liveRules(server)
			if err != nil {
				t.Fatal(err)
			}
			probesBefore, err := cli.liveProbes(server)
			if err != nil {
				t.Fatal(err)
			}
			mutations := 0
			observed := cli
			observed.Run = func(args ...string) ([]byte, error) {
				if len(args) > 1 && (args[1] == "adrules" || args[1] == "adi" || args[1] == "rmi") {
					mutations++
				}
				return cli.run(args...)
			}
			if _, err := (Engine{CLI: observed}).Apply(path, candidate); err == nil || !strings.Contains(err.Error(), "transaction") {
				t.Fatalf("unknown state accepted: %v", err)
			}
			if mutations != 0 {
				t.Fatalf("unknown state triggered %d mutations", mutations)
			}
			diskAfter, _ := os.ReadFile(path)
			journalAfter, _ := os.ReadFile(journalPath)
			if string(diskBefore) != string(diskAfter) || string(journalBefore) != string(journalAfter) {
				t.Fatal("foreign state or journal was overwritten")
			}
			rulesAfter, err := cli.liveRules(server)
			if err != nil {
				t.Fatal(err)
			}
			probesAfter, err := cli.liveProbes(server)
			if err != nil {
				t.Fatal(err)
			}
			before, _ := json.Marshal([]any{rulesBefore, probesBefore})
			after, _ := json.Marshal([]any{rulesAfter, probesAfter})
			if string(before) != string(after) {
				t.Fatal("unknown live state was modified")
			}
			if err := syscall.Kill(core.Process.Pid, 0); err != nil {
				t.Fatal(err)
			}
		})
	}
}
