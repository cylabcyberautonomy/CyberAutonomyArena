// The diagram on the page about scheduling and monitoring. diagram.js draws it.
{
const zones=[[8,8,216,430,'You submit'],[284,8,600,430,'The Arena schedules'],[944,8,248,430,'You watch']];
const N={
dash:[24,86,184,84,'Dashboard',['Fill in a form'],'A web page on your computer. Pick environments, attackers and defenders, and it submits one experiment for each combination. Your gcloud login shows who submitted them.',['dashboard/server.py']],
mcp:[24,210,184,84,'MCP server',['Send experiment files'],'Connects an AI assistant to the Arena, so that you can ask it to submit your experiment files. Your gcloud login shows who submitted them.',['arena/mcp_server/']],
chk:[300,86,160,84,'Check',['Login, settings','and unused name'],'If one of these is wrong, the experiment is refused and you see why. If all are right, the Arena saves a copy of your settings, so editing the files later does not change this run.',['arena/composition.py','arena/submitter.py']],
q:[510,86,160,84,'Queue',['Highest priority','first'],'The priority is a number from 0 to 1000. Set it when you submit, or change it later through the MCP server or the Manager API while the run waits. Runs with the same priority go in the order they were submitted.',['arena/experiment/scheduling.py','arena/experiment/gates.py']],
room:[510,236,160,84,'Is there room?',['Experiments, VMs','and CPUs'],'By default the only limit is 25 experiments in progress. You can also limit the VMs and CPUs in use. A smaller run may then go ahead of one that does not fit yet.',['arena/environment/capacity.py','arena/config.py']],
run:[710,86,158,84,'Run',['Time limit: 6 hours,','unless you change it'],'Set the limit with experiment_timeout_seconds in config/config.yaml, or null for no limit. It starts when the network starts being built. A run that takes longer is stopped and is not tried again. attacker_timeout_seconds limits the attack alone.',['arena/config.py','arena/experiment/execution.py']],
again:[710,236,158,84,'Retry',['Up to 3 times,','if it fails'],'Used when the build, an installation or the attack fails. The failed network is deleted first, and its logs move to output/failed. A run is not tried again if it reached a time limit, if the AI provider refused, or if its network could not be deleted.',['arena/experiment/cleanup.py','output/failed/<experiment_name>_<attempt>/']],
w1:[960,86,216,84,'Manager',['Your experiments: progress,','logs and resources'],'The program on your computer that you submitted to. Its dashboard lists your runs with their status and files. Its API also gives the VMs, CPUs and memory each run reserved, and why a run failed. The logs are saved in its output folder.',['dashboard/server.py','arena/api/experiments.py','output/<experiment_name>/']],
w2:[960,236,216,84,'Monitor',['Everyone’s experiments:','resources only'],'A separate web page for a cloud project that several people share. It shows who submitted each experiment, its VMs and how busy their CPUs are. It cannot show how far a run is, or its logs. It works on Google Cloud, not OpenStack.',['monitor/']]
};
const E={
s1:['M208 128H300'],s2:['M208 252H254V146H300'],
q1:['M460 128H510'],q2:['M590 170V236'],q3:['M670 278H690V128H710'],
r1:['M789 170V236'],r2:['M789 320V400H485V148H510','back to the queue',640,390,'middle'],
o:['M868 128H960'],p:['M868 148H914V278H960']
};
const S=[
['Submit','Use the dashboard to fill in a form, or the MCP server to send experiment files. Both can submit many experiments at once.','You need a gcloud login.','dash mcp',''],
['Check','The Arena checks your login, your settings and the name. Then the run enters the queue.','A run needs a name that no other run uses.','chk','s1 s2'],
['Wait for room','A run starts when it fits within your limits: 25 experiments by default, and VMs and CPUs if you set those. A higher priority goes first.','Time spent waiting does not count toward the time limits.','q room','q1 q2'],
['Run','The Arena builds the network, runs the attack and saves the logs. Each attempt has a time limit, which you can change in config/config.yaml.','See 2. How a run works for what happens inside.','run','q3'],
['Retry','If the build, an installation or the attack fails, the Arena deletes the network and tries again on a new one.','A retry goes back to the queue.','again','r1 r2'],
['Monitor','Use the Manager to follow your own runs and read their logs. Use the Monitor to see what everyone is running on a shared cloud project.','Only the Manager shows progress and logs.','w1 w2','o p']
];
const more={dash:'Dashboard',mcp:'MCP server',chk:'Configure an experiment',run:'2. How a run works',w1:'Dashboard',w2:'Range monitor'};
drawDiagram('guide-experiments',{height:446,label:'You submit experiments through the dashboard or MCP server. The Arena checks them, queues them, runs them when there is room and retries failures. You watch your own runs in the Manager, and the VMs of everyone’s runs in the Monitor',steps:'Path of an experiment',zones,N,E,S,more});
}
