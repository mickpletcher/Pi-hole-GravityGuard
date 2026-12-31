"""Exercise inspection and real git merge history without a Docker daemon."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from gravityguard.activate_candidate import AuditError, Sandbox
from tools import lifecycle


class NamespaceTests(unittest.TestCase):
    def test_reject_before_exec(self):
        for field in ('PidMode', 'IpcMode', 'UTSMode'):
            for value in ('host', 'container:peer', 'shareable', 'unknown', None):
                with self.subTest(field=field, value=value):
                    host = dict(NetworkMode='none', Privileged=False, PidMode='',
                                IpcMode='private', UTSMode='')
                    if value is None:
                        del host[field]
                    else:
                        host[field] = value
                    fixture = dict(Id='a'*64, HostConfig=host, Mounts=[],
                                   State={'Running': True},
                                   Config={'Labels': {'org.gravityguard.sandbox': 'true'}})
                    run = Mock(return_value=json.dumps([fixture]))
                    with self.assertRaises(AuditError):
                        Sandbox('fixture', run)
                    run.assert_called_once_with(['inspect', '--type', 'container', '--', 'fixture'])


class MergeTests(unittest.TestCase):
    def test_records_merge_does_not_trigger_another_sync(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(lifecycle, 'ROOT', Path(folder)):
            git = lifecycle.git
            git('init', '-b', 'main')
            git('config', 'user.name', 'Fixture')
            git('config', 'user.email', 'test@example.invalid')
            git('config', 'commit.gpgsign', 'false')

            def commit(name, title):
                Path(folder, name).write_text(title)
                git('add', name)
                git('commit', '-m', title)

            commit('README.md', 'Initial')
            git('checkout', '-b', 'automation/records-' + 'a'*40)
            commit('changelog.md', 'Sync GravityGuard records')
            git('checkout', 'main')
            git('merge', '--no-ff', '-', '-m', 'Merge pull request #7 from owner/automation/records-' + 'a'*40)
            self.assertEqual([row[2] for row in lifecycle.history()], ['Initial'])
            commit('README.md', 'Manual guide')
            commit('changelog.md', 'Sync GravityGuard records (#8)')
            commit('app.py', 'Sync GravityGuard records')
            self.assertEqual([row[2] for row in lifecycle.history()],
                             ['Initial', 'Manual guide', 'Sync GravityGuard records'])

    def test_mixed_documentation_merge_is_logged_even_with_sync_title(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(lifecycle, 'ROOT', Path(folder)):
            git = lifecycle.git
            git('init', '-b', 'main')
            git('config', 'user.name', 'Fixture')
            git('config', 'user.email', 'test@example.invalid')
            git('config', 'commit.gpgsign', 'false')
            git('commit', '--allow-empty', '-m', 'Initial')
            git('checkout', '-b', 'docs')
            for path, title in [('README.md', 'Manual edit'),
                                ('changelog.md', 'Sync GravityGuard records')]:
                Path(folder, path).write_text(title)
                git('add', path)
                git('commit', '-m', title)
            git('checkout', 'main')
            git('merge', '--no-ff', 'docs', '-m', 'Merge pull request #9 from owner/docs')
            self.assertEqual(list(lifecycle.history())[-1][0], git('rev-parse', 'HEAD'))
            git('commit', '--amend', '-m', 'Sync GravityGuard records (#9)')
            self.assertEqual(list(lifecycle.history())[-1][0], git('rev-parse', 'HEAD'))
