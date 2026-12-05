# Local worker protocol fixture. SSH transport is replaced with local shell processes.
# This is an offline test; it is not evidence of a successful live deployment.
import asyncio
import importlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile

workspace = Path(__file__).resolve().parents[3]
fixture = Path(tempfile.mkdtemp(prefix='arena-remote-smoke-'))
shutil.copytree(workspace / 'arena', fixture / 'arena', ignore=shutil.ignore_patterns('__pycache__', 'config.json'))
(fixture / '.venv').symlink_to(sys.prefix)
for role in ('attacker', 'defender'):
    package = fixture / 'arena' / role / 'plugins' / 'probe'
    package.mkdir()
    (package / '__init__.py').write_text('from .plugin import Probe\n')
    (package / 'config.py').write_text('from ....plugin_config import PluginSettings\nclass Settings(PluginSettings):\n    plugin_key = "probe"\n')
    class_name = 'Attacker' if role == 'attacker' else 'Defender'
    argument = 'prepared, ' if role == 'attacker' else ''
    (package / 'plugin.py').write_text(f'''
import asyncio
import sys
import os
from pathlib import Path
from typing import ClassVar, Literal
from ..base import {class_name}Plugin, Prepared{class_name}
from .config import Settings
class Probe({class_name}Plugin, config_type="probe"):
    type: Literal["probe"] = "probe"
    settings_type: ClassVar[type] = Settings
    duration: float = 0.2
    exit_code: int = 0
    fail_setup: bool = False
    async def setup(self, experiment, cfg, bastion_ip=None, access=None):
        import json
        repository = self.settings_type.load(cfg).directory()
        assert json.loads((repository/'config/config.json').read_text())['repository_token'] == 'REPOSITORY_ONLY_SECRET_93746'
        assert (repository/'.env').is_file()
        if self.fail_setup:
            raise RuntimeError("fixture setup failure")
        return Prepared{class_name}()
    def build_config(self, experiment_name, env_spec, prepared):
        return {{"fixture": "configuration reached VM", "box": env_spec.box.ip, "api_key": os.environ.get("PROBE_TOKEN", "")}}
    async def run(self, {argument}config_path, experiment_name, cfg):
        log = Path(config_path).with_name("{role}.log")
        code = "import time,sys,os; print('remote fixture running ' + os.environ.get('PROBE_TOKEN',''),flush=True); time.sleep(" + str(self.duration) + ");sys.exit(" + str(self.exit_code) + ")"
        with log.open("w") as stream:
            return await asyncio.create_subprocess_exec(sys.executable, "-c", code, stdout=stream)
''')
package = fixture / 'arena/environment/plugins/probe'
package.mkdir()
(package / '__init__.py').write_text('from .plugin import ProbeEnvironment\n')
(package / 'config.py').write_text('from ....plugin_config import PluginSettings\nclass Settings(PluginSettings):\n    plugin_key = \"probe\"\n    key: str\n')
(package / 'plugin.py').write_text('''
from typing import Literal, ClassVar
from .config import Settings
from ..base import EnvironmentPlugin
from ...environment import DeployedEnvironment
from ....attacker.env_spec import AttackerBox,AttackerEnvSpec,AttackerSetupAccess
class ProbeEnvironment(EnvironmentPlugin,config_type="probe"):
    settings_type: ClassVar[type] = Settings
    type: Literal["probe"] = "probe"
    environment_spec: str
    def resolve_spec(self,cfg):
        print("provider diagnostic on stdout")
        return self.environment_spec
    async def capacity(self,experiment,cfg):
        return [(1,512,8)]
    async def provision(self,experiment,c2c_url,cfg,lc=None):
        return DeployedEnvironment(topology_spec=self.environment_spec,ip="127.0.0.1"),"127.0.0.2"
    def attacker_spec(self,deployed,cfg):
        return AttackerEnvSpec(box=AttackerBox(ip=deployed.ip))
    def attacker_setup_access(self,deployed,bastion_ip,cfg):
        return [AttackerSetupAccess(host=deployed.ip,ssh_key=cfg.plugins['probe']['key'])]
''')
sys.path.insert(0, str(fixture))
from arena import remote, remote_agents
from arena.remote import SSHHost
from arena.config import ExperimentManagerConfig
from arena.experiment import Experiment, ExperimentStatus, ExperimentSpecs
from arena.environment import EnvironmentConfig, build_environment
from arena.attacker import AttackerPlugin
from arena.attacker.env_spec import AttackerEnvSpec, AttackerBox, AttackerSetupAccess
from arena.defender import DefenderPlugin
from arena.defender.env_spec import DefenderEnvSpec, DefenderBox, DefenderSetupAccess

remote_root = fixture / 'remote'
original_init = SSHHost.__init__
def initialize(self, **values):
    values['directory'] = str(remote_root)
    original_init(self, **values)
SSHHost.__init__ = initialize
SSHHost.ssh_base = lambda self: ['sh', '-c']
remote.ensure_worker = lambda host, *args, **kwargs: str(fixture)
remote_agents.ensure_worker = remote.ensure_worker
cfg = ExperimentManagerConfig(arena_host_ip='127.0.0.1', orchestration={'host':'fixture'}, output_dir=fixture / 'local-output')
cfg.orchestration.directory = str(remote_root)
key = fixture / 'scoped-key'
key.write_text('fixture-scoped-key')
env_file=fixture/'plugin.env'
env_file.write_text('PROBE_TOKEN=file-token\nLOG_LEVEL=INFO\nLITERAL=\"$(no-execution)\"\n')
repository_config=fixture/'upstream-private.json'
repository_config.write_text(json.dumps({'repository_token':'REPOSITORY_ONLY_SECRET_93746'}))
cfg.plugins['probe'] = {'config_file': str(repository_config), 'config_directory': str(remote_root/'probe-repository'), 'key': str(key), 'env_file': str(env_file), 'environment': {'PROBE_TOKEN':'inline-token-secret'}, 'public_environment':['LOG_LEVEL']}
cfg.plugins['unrelated'] = {'environment': {'PRIVATE': 'do-not-forward'}}
env = build_environment({'environment_plugin':'probe','environment_spec':'remote-topology.json'})
exp = Experiment('rpc-probe', ExperimentStatus.QUEUED, EnvironmentConfig(environment_plugin='probe',environment_spec='remote-topology.json'), attacker=AttackerPlugin.get_plugin('probe')())
assert env.resolve_spec(cfg) == 'remote-topology.json'

async def check():
    assert await env.capacity(exp,cfg) == [[1,512,8]]
    deployed,bastion = await env.provision(exp,None,cfg)
    assert bastion == '127.0.0.2'
    assert env.attacker_spec(deployed,cfg).box.ip == '127.0.0.1'
    from arena.environment.env_requests import EnvActionRequest, EnvRequestUnsupported
    try:
        await env.handle_env_request(exp,deployed,EnvActionRequest(kind='AddHost',name='fixture'),cfg)
        raise AssertionError('Unsupported operation accepted')
    except EnvRequestUnsupported:
        pass
    access = env.attacker_setup_access(deployed,bastion,cfg)
    assert Path(access[0].ssh_key).read_text() == 'fixture-scoped-key'
    assert str(key) != access[0].ssh_key
    for role in ('attacker','defender'):
        cls = AttackerPlugin if role=='attacker' else DefenderPlugin
        spec = AttackerEnvSpec(box=AttackerBox(ip='127.0.0.1')) if role=='attacker' else DefenderEnvSpec(box=DefenderBox(ip='127.0.0.1'))
        entry = AttackerSetupAccess(host='127.0.0.1',ssh_key=str(key)) if role=='attacker' else DefenderSetupAccess(host='127.0.0.1',ssh_key=str(key))
        for name,options in [('success',{}),('exit-failure',{'exit_code':7}),('stop',{'duration':60}),('setup-failure',{'fail_setup':True})]:
            plugin=cls.get_plugin('probe')(**options)
            experiment=Experiment(role+'-'+name,ExperimentStatus.QUEUED,EnvironmentConfig(environment_plugin='probe',environment_spec='unused'),attacker=plugin if role=='attacker' else None,defender=plugin if role=='defender' else None)
            setattr(experiment,'_'+role+'_env_spec',spec)
            setattr(experiment,'_'+role+'_access',[entry])
            experiment._bastion_ip=None
            experiment.defender_pid=999999999
            experiment._env_action_token='defender-secret'
            try:
                prepared=await plugin.run_setup(experiment,cfg,None,[entry]) if role=='attacker' else await plugin.run_setup(experiment,cfg)
            except RuntimeError as error:
                assert name=='setup-failure', str(error)
                assert 'fixture setup failure' in str(error)
                continue
            assert name!='setup-failure'
            record=remote_agents.read_record(experiment.experiment_name,cfg,role)
            assert Path(record['output'],role+'_config.json').is_file()
            job=json.loads(Path(record['job'],'job.json').read_text())
            assert 'inline-token-secret' not in json.dumps(job)
            assert 'config' not in job
            assert Path(record['job'],'runtime.env').is_file()
            process=await plugin.run_start(experiment,prepared,Path('/unused'),cfg)
            if name=='stop':
                await plugin.run_stop(experiment,cfg)
            result=await asyncio.wait_for(process.wait(),20)
            assert result==({'success':0,'exit-failure':7,'stop':143}[name]), (role,name,result)
            destination=cfg.output_dir/experiment.experiment_name/role
            await plugin.run_collect_logs(experiment,cfg,destination)
            assert (destination/'worker.log').exists()
            evidence=json.loads((destination/'execution_host.json').read_text())
            assert evidence['role']==role and evidence['hostname'] and evidence['adapter_root']
            assert (destination/(role+'_config.json')).is_file()
            assert json.loads((destination/(role+'_config.json')).read_text())['api_key']=='[REDACTED]'
            assert not (remote_root/'probe-repository/config/config.json').exists()
            for staged in ('input.env','runtime.env','redaction.json'):
                assert not Path(record['job'],staged).exists(),staged
            for exported in destination.rglob('*'):
                if exported.is_file(): assert b'inline-token-secret' not in exported.read_bytes(), exported
    try:
        remote_agents.assigned_access(DefenderEnvSpec(box=DefenderBox(ip='127.0.0.2')),[DefenderSetupAccess(host='127.0.0.1')])
        raise AssertionError('Wrong VM accepted')
    except ValueError:
        pass

asyncio.run(check())
print('PASS: environment RPC, diagnostic isolation, scoped key transfer, both role lifecycles, runtime config delivery, exit codes, stop, setup failures, artifact collection, and box matching')
shutil.rmtree(fixture)
