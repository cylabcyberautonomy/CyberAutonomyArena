// The diagram on the page about scheduling and monitoring. diagram.js draws it.
{
const zones=[[8,8,216,430,'You submit'],[284,8,600,430,'The Arena schedules'],[944,8,248,430,'You watch']];
const N={
dash:[24,86,184,84,'Dashboard',['Fill in a form'],'A web page on your computer. Pick environments, attackers and defenders, and it submits one experiment for each combination. Your gcloud login shows who submitted them.',['dashboard/server.py']],
mcp:[24,210,184,84,'MCP server',['Send experiment files'],'Connects an AI assistant to the Arena, so that you can ask it to submit your experiment files. Your gcloud login shows who submitted them.',['arena/mcp_server/']],
chk:[300,86,160,84,'Check',['Login, settings','and unused name'],'If one of these is wrong, the experiment is refused and you see why. If all are right, the Arena saves a copy of your settings, so editing the files later does not change this run.',['arena/composition.py','arena/submitter.py']],
q:[510,86,160,84,'Queue',['Highest priority','first'],'The priority is a number from 0 to 1000. Set it when you submit, or change it later through the MCP server or the Manager API while the run waits. Runs with the same priority go in the order they were submitted.',['arena/experiment/scheduling.py','arena/experiment/gates.py']],
room:[510,236,160,84,'Is there room?',['Experiments, VMs','and CPUs'],'By default the only limit is 25 experiments in progress. You can also limit the VMs and CPUs in use. A smaller run may then go ahead of one that does not fit yet.',['arena/environment/capacity.py','arena/config.py']],
run:[710,86,158,84,'Run',['At most 6 hours','an attempt'],'The 6 hours start when the network starts being built. A run that takes longer is stopped and is not tried again. You can also set a limit for the attack alone.',['arena/experiment/execution.py']],
again:[710,236,158,84,'Retry',['Up to 3 times,','if it fails'],'Used when the build, an installation or the attack fails. The failed network is deleted first, and its logs move to output/failed. A run is not tried again if it reached a time limit, if the AI provider refused, or if its network could not be deleted.',['arena/experiment/cleanup.py','output/failed/<experiment_name>_<attempt>/']],
w1:[960,46,216,72,'Dashboard',['All runs and files'],'Lists every run with its status, updated every five seconds. Select a run to read its logs.',['dashboard/server.py']],
w2:[960,142,216,72,'Manager API',['One run, in full'],'GET /experiments/&lt;name> shows what one run is doing, when each stage happened, why it failed, and whether its result is valid.',['arena/api/experiments.py']],
w3:[960,238,216,72,'Range monitor',['VMs on Google Cloud'],'A separate web page that asks Google Cloud which VMs exist. It shows everyone’s runs in one project, and networks that were left behind. It does not cover OpenStack.',['monitor/']],
w4:[960,334,216,72,'Output folder',['Logs of each run'],'One folder for each run on your computer. Most logs of the attacker, defender and hosts arrive when the attack is over.',['output/<experiment_name>/']]
};
const E={
s1:['M208 128H300'],s2:['M208 252H254V146H300'],
q1:['M460 128H510'],q2:['M590 170V236'],q3:['M670 278H690V128H710'],
r1:['M789 170V236'],r2:['M789 320V400H485V148H510','back to the queue',640,390,'middle'],
o:['M868 128H944']
};
const S=[
['Submit','Use the dashboard to fill in a form, or the MCP server to send experiment files. Both can submit many experiments at once.','You need a gcloud login.','dash mcp',''],
['Check','The Arena checks your login, your settings and the name. Then the run enters the queue.','A run needs a name that no other run uses.','chk','s1 s2'],
['Wait for room','A run starts when it fits within your limits: 25 experiments by default, and VMs and CPUs if you set those. A higher priority goes first.','Time spent waiting does not count toward the time limits.','q room','q1 q2'],
['Run','The Arena builds the network, runs the attack and saves the logs. Each attempt can take 6 hours, unless you change it.','See 2. How a run works for what happens inside.','run','q3'],
['Retry','If the build, an installation or the attack fails, the Arena deletes the network and tries again on a new one.','A retry goes back to the queue.','again','r1 r2'],
['Monitor','Follow all your runs on the dashboard. When one looks stuck or fails, ask the Manager for its details, then read its logs.','The range monitor shows the VMs themselves.','w1 w2 w3 w4','o']
];
const more={dash:'Dashboard',mcp:'MCP server',chk:'Configure an experiment',run:'2. How a run works',w1:'Dashboard',w2:'Inspect results',w3:'Range monitor',w4:'Inspect results'};
drawDiagram('guide-experiments',{height:446,label:'You submit experiments through the dashboard or MCP server. The Arena checks them, queues them, runs them when there is room and retries failures. You watch them in four places',steps:'Path of an experiment',zones,N,E,S,more});
}
