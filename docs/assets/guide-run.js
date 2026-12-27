// The diagram on the page about how a run works. diagram.js draws it.
{
const zones=[[8,8,232,512,'Your computer'],[300,8,892,512,'Your cloud'],[590,46,586,458,'Network for this run','z2']];
const N={
mgr:[24,190,200,112,'Arena Manager',['Decides when each','plugin acts, and','connects over SSH'],'Drives every run in the same order, whichever plugins you choose. Stopping it cancels the runs in progress.',['arena/experiment/execution.py']],
out:[24,390,200,92,'Results',['Logs and status, one','folder for each run'],'Copied here before the VMs are deleted.',['output/<experiment_name>/']],
orch:[316,190,200,112,'Orchestration VM',['Environment plugin','runs here'],'The environment plugin runs here because this machine holds the login for your cloud. All your runs share it.',['arena/environment/remote.py']],
atk:[610,88,230,92,'Attacker VM',['Attacker plugin runs here'],'The attacker’s repository is installed here, and the attack starts from here.',['arena/attacker/plugins/base.py']],
def:[610,394,230,92,'Defender VM',['Defender plugin runs here'],'The defender’s repository is installed here. This VM is not created when the run has no defender.',['arena/defender/plugins/base.py']],
hosts:[930,230,226,100,'Hosts',['The machines under attack'],'The attacker tries to break into these. They also record their own logs, which are the best evidence of what really happened.',['arena/environment/plugins/mhbench/collect.py']]
};
const E={
c:['M224 246H316'],b:['M516 246H590','builds',553,236,'middle'],
sa:['M124 190V130H610','installs, starts',420,120,'middle'],sd:['M200 302V350H550V440H610','installs, starts',420,340,'middle'],
at:['M840 130H1080V230','attacks',960,120,'middle'],de:['M840 450H1080V330','protects',960,470,'middle'],
ev:['M1000 330V416H840','alerts',910,406,'middle'],
lo:['M100 302V390']
};
const S=[
['Wait','The environment plugin reports the size of the network. The run waits in the queue until there is room for it.','Queued','mgr orch','c'],
['Build','The environment plugin creates the hosts, the attacker VM and the defender VM, and sets them up.','Deploying, Deployed, then Configuring','orch atk def hosts','c b'],
['Install attacker','The attacker’s repository is downloaded to the attacker VM and set up. It does not attack yet.','Configured','mgr atk','sa'],
['Install defender','The defender’s repository is downloaded to the defender VM and set up, and the defense starts. A run without a defender skips this.','Configured','mgr def','sd'],
['Attack','The attacker starts. It and the defender run at the same time, until the attacker finishes or reaches its time limit.','Running','atk hosts def','at de ev'],
['Collect and delete','The Arena copies the logs from every machine. Then the environment plugin deletes the whole network.','Running, then Finished, TimedOut, Blocked or Error','mgr out orch atk def hosts','lo c b sa sd']
];
const more={mgr:'3. Schedule and monitor',out:'3. Schedule and monitor',orch:'1. Plugins',atk:'1. Plugins',def:'1. Plugins',hosts:'Results and evidence'};
drawDiagram('guide-run',{height:528,label:'The Arena Manager on your computer, the orchestration VM in your cloud, and the network that is built for one run, with an attacker VM, a defender VM and hosts',steps:'Stages of a run',status:'Status: ',zones,N,E,S,more});
}
