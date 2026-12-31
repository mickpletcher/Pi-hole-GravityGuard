import json
import unittest
from unittest.mock import Mock, patch
from pathlib import Path
from gravityguard.activate_candidate import Sandbox, activate, AuditError
from gravityguard.core import digest
from gravityguard.build_candidate import build
from tests.fixtures import CandidateFixture

class ActivationTests(CandidateFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.report=build(self.base,self.result,self.feeds)
        self.old=digest(self.base)
        self.new=digest(self.result)
        self.before=("NOERROR",("192.0.2.10",));self.after=("NOERROR",("0.0.0.0",))
        self.state=self.old
        self.sandbox=Mock()
        self.sandbox.active_hash.side_effect=lambda:self.state
        self.sandbox.probe.side_effect=lambda domain:self.before if self.state==self.old else self.after
        self.sandbox.swap.side_effect=lambda expected:setattr(self,"state",self.new)
        self.sandbox.rollback.side_effect=lambda expected:setattr(self,"state",self.old)
    def invoke(self,**kw):
        return activate(self.sandbox,self.result,kw.get("current",self.old),kw.get("candidate",self.new),
                        "play.example.test",self.before,self.after)
    def test_reload_and_probe_success(self):
        r=self.invoke()
        self.assertEqual(r["state"],"SANDBOX_ACTIVATED_VERIFIED")
        self.assertFalse(r["production"])
        self.sandbox.reload.assert_called_once()
        self.sandbox.rollback.assert_not_called()
        self.assertEqual(self.state,self.new)
    def test_reload_failure_restores_original(self):
        self.sandbox.reload.side_effect=AuditError("reload command failed")
        with self.assertRaisesRegex(AuditError,"original digest and DNS behavior verified"):
            self.invoke()
        self.sandbox.rollback.assert_called_once_with(self.old)
        self.assertEqual(self.state,self.old)
    def test_wrong_dns_response_restores_original(self):
        self.sandbox.probe.side_effect=lambda domain:self.before
        with patch("gravityguard.activate_candidate.time.monotonic",side_effect=[0,11]):
            with self.assertRaisesRegex(AuditError,"original digest and DNS behavior verified"):
                self.invoke()
        self.sandbox.rollback.assert_called_once_with(self.old)
    def test_reject_changed_baseline_and_unapproved_candidate(self):
        with self.assertRaises(AuditError):
            self.invoke(candidate="f"*64)
        self.state="e"*64
        with self.assertRaises(AuditError):
            self.invoke()
        self.sandbox.swap.assert_not_called()
        self.sandbox.reload.assert_not_called()
    def test_unknown_postswap_digest_never_overwritten(self):
        self.sandbox.swap.side_effect=lambda expected:setattr(self,"state","e"*64)
        self.sandbox.reload.side_effect=AuditError("unknown")
        with self.assertRaisesRegex(AuditError,"rollback not verified"):
            self.invoke()
        self.sandbox.rollback.assert_not_called()
    def test_rollback_failure_reported(self):
        self.sandbox.reload.side_effect=AuditError("reload failed")
        self.sandbox.rollback.side_effect=AuditError("rollback failed")
        with self.assertRaisesRegex(AuditError,"rollback not verified"):
            self.invoke()

class SandboxTests(unittest.TestCase):
    def config(self):
        return {"Id":"a"*64,"State":{"Running":True},"Config":{"Labels":{"org.gravityguard.sandbox":"true"}},
                "HostConfig":{"NetworkMode":"none","Privileged":False,
                              "PidMode":"","IpcMode":"private","UTSMode":""},"Mounts":[]}
    def test_isolation_guards(self):
        for field,value in [('Mounts',[{"Type":"bind"}]),('Config',{}),('HostConfig',{"NetworkMode":"host","Privileged":False})]:
            c=self.config();c[field]=value
            run=Mock(return_value=json.dumps([c]))
            with self.assertRaises(AuditError):
                Sandbox("fixture",run)
            run.assert_called_once()
    def test_reload_command_is_scoped_to_verified_container(self):
        run=Mock(side_effect=[json.dumps([self.config()]),""])
        s=Sandbox("fixture",run)
        s.reload()
        run.assert_called_with(["exec","a"*64,"pihole","reloadlists"])
if __name__=="__main__": unittest.main()
