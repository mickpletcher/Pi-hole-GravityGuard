#!/usr/bin/env python3
"""Experimental activation in a dedicated, disconnected Pi-hole Docker test container only."""
import argparse
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import sys
import time
from uuid import uuid4

from .snapshots import AuditError, digest, exact, snapshot
from .build_candidate import SCHEMA

ACTIVE="/etc/pihole/gravity.db"
HEX=re.compile(r"[0-9a-f]{64}")
CONTAINER_ID=re.compile(r"[0-9a-f]{64}")

def docker(args):
    result=subprocess.run(["docker",*args],capture_output=True,text=True,timeout=60)
    if result.returncode!=0:
        raise AuditError(f"Docker {args[0]} failed (exit {result.returncode})")
    return result.stdout

class Sandbox:
    """Fail closed unless a dedicated test container is network-isolated and unmounted."""
    def __init__(self, reference, run=docker):
        self.run=run
        info=json.loads(run(["inspect","--type","container","--",reference]))
        if not isinstance(info,list) or len(info)!=1:
            raise AuditError("Cannot verify exactly one isolated test container")
        c=info[0]; host=c.get("HostConfig",{}); config=c.get("Config",{})
        cid=c.get("Id","")
        if (not CONTAINER_ID.fullmatch(cid) or c.get("State",{}).get("Running") is not True
                or (config.get("Labels") or {}).get("org.gravityguard.sandbox")!="true"
                or host.get("NetworkMode")!="none" or c.get("Mounts")!=[]
                or host.get("Privileged") is not False
                or host.get("PidMode") not in ("", "private")
                or host.get("IpcMode") not in ("private", "none")
                or host.get("UTSMode") not in ("", "private")
                or host.get("CapAdd") or host.get("Devices") or host.get("DeviceRequests")):
            raise AuditError("Refusing non-isolated or unverified container")
        self.cid=cid
        tag=uuid4().hex
        self.stage=f"/etc/pihole/.gg-{tag}.candidate"
        self.backup=f"/etc/pihole/.gg-{tag}.backup"
        self.restore=f"/etc/pihole/.gg-{tag}.restore"

    def exec(self,*args):
        return self.run(["exec",self.cid,*args])

    def sha(self,path):
        parts=self.exec("sha256sum",path).split()
        value=parts[0] if parts else ""
        if not HEX.fullmatch(value):
            raise AuditError("Invalid container digest output")
        return value

    def assert_quiet_db(self):
        result=self.exec("sh","-c",
            'test -f "$1" && test ! -L "$1" && test ! -e "$1-wal" && test ! -e "$1-shm" && test ! -e "$1-journal" && echo ready',
            "gg",ACTIVE)
        if result.strip()!="ready":
            raise AuditError("Active sandbox database not a standalone ordinary file")

    def active_hash(self):
        self.assert_quiet_db()
        return self.sha(ACTIVE)

    def prepare(self,candidate,approved_candidate,approved_current):
        self.assert_quiet_db()
        ownership=self.exec("stat","-c","%u:%g %a",ACTIVE).strip().split()
        if len(ownership)!=2 or not re.fullmatch(r"[0-9]+:[0-9]+",ownership[0]) or not re.fullmatch(r"[0-7]{3,4}",ownership[1]):
            raise AuditError("Cannot determine sandbox database ownership/permissions")
        self.run(["cp",str(candidate),f"{self.cid}:{self.stage}"])
        if self.sha(self.stage)!=approved_candidate:
            raise AuditError("Staged transfer digest mismatch")
        self.exec("chown",ownership[0],self.stage)
        self.exec("chmod",ownership[1],self.stage)
        self.exec("cp","-p",ACTIVE,self.backup)
        if self.sha(self.backup)!=approved_current or self.active_hash()!=approved_current:
            raise AuditError("Baseline or rollback digest changed before activation")

    def swap(self,approved_current):
        # No scheduler/admin writers are allowed in this disposable fixture.
        if self.active_hash()!=approved_current:
            raise AuditError("Baseline changed before swap")
        self.exec("mv","-f",self.stage,ACTIVE)

    def reload(self):
        # Documented Pi-hole command; never invokes -g.
        self.exec("pihole","reloadlists")

    def probe(self,domain):
        result=self.exec("dig","@127.0.0.1",domain,"A","+time=2","+tries=1","+noall","+comments","+answer")
        match=re.search(r"status:\s*([A-Z]+)",result)
        if not match:
            raise AuditError("DNS probe did not return a status")
        answers=[]
        for line in result.splitlines():
            fields=line.split()
            if len(fields)==5 and fields[0].lower().rstrip(".")==domain and fields[3]=="A":
                answers.append(str(ipaddress.IPv4Address(fields[4])))
        return match.group(1),tuple(sorted(answers))

    def rollback(self,approved_current):
        if self.sha(self.backup)!=approved_current:
            raise AuditError("Rollback backup digest mismatch")
        self.exec("cp","-p",self.backup,self.restore)
        self.exec("mv","-f",self.restore,ACTIVE)
        self.reload()
        if self.active_hash()!=approved_current:
            raise AuditError("Rollback digest verification failed")

    def cleanup_stage(self):
        self.exec("rm","-f",self.stage,self.restore)
        # Retain backup for forensic and rollback testing; disposal belongs to fixture owner.

def activate(sandbox,candidate,approved_current,approved_candidate,domain,before,after):
    if not HEX.fullmatch(approved_current) or not HEX.fullmatch(approved_candidate) or approved_current==approved_candidate:
        raise AuditError("Require different, explicitly approved baseline and candidate SHA-256 digests")
    if not exact(domain) or not domain.endswith(".test") or before==after:
        raise AuditError("Require a synthetic .test DNS probe with different before/after expectations")
    candidate=Path(candidate).resolve(strict=True)
    with snapshot(candidate,SCHEMA) as (_,sha):
        if sha!=approved_candidate:
            raise AuditError("Candidate digest is not the reviewed digest")
    if sandbox.active_hash()!=approved_current:
        raise AuditError("Sandbox baseline is not the reviewed digest")
    if sandbox.probe(domain)!=before:
        raise AuditError("Baseline DNS probe did not match")
    swapped=False
    try:
        sandbox.prepare(candidate,approved_candidate,approved_current)
        # Mark swap attempted before the command, since an interrupted command can be ambiguous.
        swapped=True
        sandbox.swap(approved_current)
        sandbox.reload()
        deadline=time.monotonic()+10
        while True:
            if sandbox.active_hash()==approved_candidate and sandbox.probe(domain)==after:
                break
            if time.monotonic()>=deadline:
                raise AuditError("Post-reload DNS or digest verification failed")
            time.sleep(.25)
        return {"state":"SANDBOX_ACTIVATED_VERIFIED","current_sha256":approved_current,
                "candidate_sha256":approved_candidate,"production":False}
    except (AuditError,OSError,ValueError,subprocess.SubprocessError,KeyboardInterrupt) as error:
        if swapped:
            try:
                actual=sandbox.active_hash()
                if actual==approved_candidate:
                    sandbox.rollback(approved_current)
                elif actual!=approved_current:
                    raise AuditError("Unknown active digest; refusing blind overwrite")
                if sandbox.active_hash()!=approved_current or sandbox.probe(domain)!=before:
                    raise AuditError("Original DNS behavior not verified")
            except (AuditError,OSError,ValueError,subprocess.SubprocessError,KeyboardInterrupt) as rollback_error:
                raise AuditError(f"Sandbox activation failed; rollback not verified: {rollback_error}") from error
            raise AuditError("Sandbox activation failed; original digest and DNS behavior verified") from error
        raise
    finally:
        try:
            sandbox.cleanup_stage()
        except (AuditError,OSError,ValueError,subprocess.SubprocessError):
            print("GravityGuard: sandbox temporary file cleanup failed; inspect fixture",file=sys.stderr)

def expectation(value):
    if value=="NXDOMAIN":
        return ("NXDOMAIN",())
    try:
        return ("NOERROR",(str(ipaddress.IPv4Address(value)),))
    except ValueError:
        raise argparse.ArgumentTypeError("Expected NXDOMAIN or one IPv4 answer")

def main(argv=None, *, prog="python3 -m gravityguard.activate_candidate"):
    p=argparse.ArgumentParser(prog=prog, description=__doc__)
    p.add_argument("--sandbox-container",required=True)
    p.add_argument("--candidate",required=True)
    p.add_argument("--approved-current-sha256",required=True)
    p.add_argument("--approved-candidate-sha256",required=True)
    p.add_argument("--test-domain",required=True)
    p.add_argument("--before",required=True,type=expectation)
    p.add_argument("--after",required=True,type=expectation)
    a=p.parse_args(argv)
    try:
        result=activate(Sandbox(a.sandbox_container),a.candidate,a.approved_current_sha256,
                        a.approved_candidate_sha256,a.test_domain,a.before,a.after)
        print(json.dumps(result,indent=2))
        return 0
    except (AuditError,OSError,ValueError,subprocess.SubprocessError) as error:
        print(f"GravityGuard: sandbox activation failed: {error}",file=sys.stderr)
        return 2
if __name__=="__main__":
    sys.exit(main())
