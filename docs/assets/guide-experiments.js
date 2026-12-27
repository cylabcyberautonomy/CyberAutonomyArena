// The diagram on the page about scheduling and monitoring. diagram.js draws it.
{
const zones=[[8,8,216,430,'You submit'],[284,8,600,430,'The Arena schedules'],[944,8,248,430,'You watch']];
const N={
dash:[24,86,184,84,'Dashboard',['Fill in a form'],'Submits every combination of the plugins that you pick. It uses your gcloud login.',['dashboard/server.py']],
mcp:[24,210,184,84,'MCP server',['Send experiment files'],'Lets an AI assistant submit experiment files for you. It uses your gcloud login.',['arena/mcp_server/']],
chk:[300,86,160,84,'Check',['Login, settings','and unused name'],'A mistake is reported now, before anything is built. The Arena saves a copy of your settings, so editing the files later does not change this run.',['arena/composition.py','arena/submitter.py']],
q:[510,86,160,84,'Queue',['Highest priority','first'],'You can change the priority of a run while it waits. A smaller run may go ahead of one that does not fit yet.',['arena/experiment/scheduling.py','arena/experiment/gates.py']],
room:[510,236,160,84,'Is there room?',['Experiments, VMs','and CPUs'],'By default, 25 experiments can be in progress. The limits on VMs and CPUs are off until you set them.',['arena/environment/capacity.py','arena/config.py']],
run:[710,86,158,84,'Run',['At most 6 hours','an attempt'],'The clock starts when the network starts being built. You can also limit the attack itself, which has no limit by default.',['arena/experiment/execution.py']],
again:[710,236,158,84,'Retry',['Up to 3 times,','if it fails'],'The failed network is deleted first, and its logs are kept. A run whose attack finished is never repeated.',['arena/experiment/cleanup.py']],
w1:[960,46,216,72,'Dashboard',['Every run, live'],'Refreshes every five seconds. It also opens the files of a run.',['dashboard/server.py']],
w2:[960,142,216,72,'Manager API',['One run, in full'],'GET /experiments/<name> gives the status, the errors, and whether the run is valid.',['arena/api/experiments.py']],
w3:[960,238,216,72,'Range monitor',['VMs on Google Cloud'],'Shows everyone’s runs in one Google Cloud project, including VMs that were left behind.',['monitor/']],
w4:[960,334,216,72,'Output folder',['Logs of each run'],'The logs of the Arena, the attacker, the defender and the hosts.',['output/<experiment_name>/']]
};
const E={
s1:['M208 128H300'],s2:['M208 252H254V146H300'],
q1:['M460 128H510'],q2:['M590 170V236'],q3:['M670 278H690V128H710'],
r1:['M789 170V236'],r2:['M789 320V400H485V148H510','back to the queue',640,390,'middle'],
o:['M868 128H944']
};
const S=[
['Submit','Use the dashboard to fill in a form, or the MCP server to send experiment files. Both can submit many experiments at once.','You need a gcloud login.','dash mcp','s1 s2'],
['Check','The Arena checks your settings before it builds anything. Then the run enters the queue.','A run needs a name that no other run uses.','chk q','q1'],
['Wait for room','The next run starts when its VMs fit within your limits. Runs with a higher priority go first.','Time spent waiting does not count toward the time limits.','q room','q2 q3'],
['Run','A run has a limit of 6 hours for each attempt, unless you change it.','See 2. How a run works for what happens inside.','run',''],
['Retry','If something fails before or during the attack, the Arena deletes the network and tries again.','A retry goes back to the queue.','run again q','r1 r2'],
['Monitor','Follow all your runs on the dashboard. When one looks stuck or fails, ask the Manager for its details, then read its logs.','The range monitor shows the VMs themselves.','w1 w2 w3 w4','o']
];
const more={dash:'Dashboard',mcp:'MCP server',chk:'Configure an experiment',run:'2. How a run works',w1:'Dashboard',w2:'Inspect results',w3:'Range monitor',w4:'Inspect results'};
drawDiagram('guide-experiments',{height:446,label:'You submit experiments through the dashboard or MCP server. The Arena checks them, queues them, runs them when there is room and retries failures. You watch them in four places',steps:'Path of an experiment',zones,N,E,S,more});
}
