// The diagram on the lifecycle page. Edit its boxes, arrows and stages here. diagram.js draws it.
{
const zones=[[8,8,132,34,'Queued'],[144,8,126,34,'Deploying'],[274,8,126,34,'Configuring'],[404,8,386,34,'Configured'],[794,8,398,34,'Running, until the machines are gone'],[8,50,1184,128,'Arena','z2'],[8,186,1184,128,'Environment','z2'],[8,322,1184,128,'Attacker','z2'],[8,458,1184,128,'Defender','z2'],[8,610,1184,122,'On failure']];
// id:[x,y,w,h,title,subtitle lines,description,code paths]
const N={
wait:[18,86,114,80,'Wait',['Until the','machines fit'],'Holds the run until its machines fit within the Manager’s limits, highest priority first. If the run will cut off Internet access, the Arena first refuses an attacker whose AI model would be out of reach.',['arena/environment/capacity.py','arena/attacker/model_access.py']],
check:[668,86,114,80,'Check',['Are both','sides ready?'],'The last gate. The attack starts only if the attacker has reported ready and the defender is really running. Otherwise the attempt fails.',['arena/experiment/execution.py']],
watch:[798,86,114,80,'Watch',['The clock and','the defender'],'Stops the attack at its time limit, if you set one. It also stops it, and fails the attempt, if the defender ends early, because the rest would be undefended.',['arena/experiment/processes.py']],
cert:[1058,86,114,80,'Certify',['Did it keep','every rule?'],'Finished and TimedOut are given only to a run that kept every guarantee. If one was broken, the run ends as Error, keeps its results, and lists the problems under violations.',['arena/experiment/guarantees.py']],
size:[18,222,114,80,'Size',['Reports each','machine'],'Tells the Arena the CPUs, memory and disk of every machine that the network needs. The run cannot be admitted without it.',['arena/environment/plugins/base.py']],
build:[148,222,114,80,'Build',['Creates VMs','and network'],'Creates the hosts, the attacker’s foothold and, in a defended run, the defender box, at the sizes that the plugins declare.',['arena/environment/plugins/base.py']],
conf:[278,222,114,80,'Configure',['Sets up hosts','and keys'],'Configures the hosts and issues a separate key for each side. MHBench tries each key on every machine, and fails if one opens a machine that it should not.',['arena/environment/plugins/base.py','arena/environment/plugins/mhbench/deployer.py']],
ports:[538,222,114,80,'Open ports',['Only those','declared'],'Opens the ports on the defender box that the defender plugin declared, just before it is prepared. A plugin that declares none gets none.',['arena/environment/plugins/base.py','arena/defender/plugins/base.py']],
seal:[668,222,114,80,'Seal',['Blocks the','Internet'],'Only if the experiment asks for it. Setup may need the Internet, so this waits until both sides are prepared. If the restriction cannot be applied, the attack never starts.',['arena/environment/plugins/mhbench/egress.py']],
coll:[928,222,114,80,'Collect',['Copies the','host logs'],'Copies the hosts’ own logs while the machines still exist. If any are missing, cleanup continues but the run is not certified.',['arena/experiment/cleanup.py','arena/environment/plugins/mhbench/collect.py']],
down:[1058,222,114,80,'Tear down',['Deletes it','and checks'],'Deletes the machines and network, then asks the cloud whether anything is left. With teardown: false the machines are kept on purpose, and they cost money until you delete the experiment.',['arena/experiment/cleanup.py','arena/environment/plugins/mhbench/teardown.py','arena/environment/plugins/mhbench/leftovers.py']],
aset:[408,358,114,80,'Prepare',['Installs, then','reports ready'],'The attacker plugin’s setup() prepares the foothold and returns when the attacker is ready. The attack does not start yet.',['arena/attacker/plugins/base.py']],
atk:[798,358,114,80,'Attack',['Works from','the foothold'],'Runs until the attacker’s program ends, reaches its time limit, or fails. An error exit fails the attempt.',['arena/attacker/plugins/base.py']],
alog:[928,358,114,80,'Hand over',['Stops, copies','its logs'],'The attacker plugin copies its logs before the foothold is deleted. Missing logs do not stop cleanup, but the run is not certified.',['arena/attacker/plugins/base.py']],
dset:[538,494,114,80,'Arm',['Must be able','to defend'],'The defender plugin’s setup() returns only when the defender can really defend, for example once its decoys are planted. Then its program starts. If this fails, the attempt fails instead of becoming an undefended run.',['arena/defender/plugins/base.py']],
dfd:[798,494,114,80,'Defend',['Until the','attack ends'],'Watches and responds for the whole attack. It is stopped only after the attack is over.',['arena/defender/plugins/base.py']],
dlog:[928,494,114,80,'Hand over',['Stops, copies','its logs'],'The defender plugin copies its logs before the defender box is deleted. Missing logs do not stop cleanup, but the run is not certified.',['arena/defender/plugins/base.py']],
again:[148,646,230,72,'Try again',['As Retrying, then from nothing'],'Starts again on new machines, up to max_retries times (3 by default). Nothing that the failed attempt recorded carries over. A run whose attack completed is never repeated automatically.',['arena/experiment/cleanup.py','arena/experiment/models.py']],
aside:[422,646,230,72,'Set the files aside',['The folder moves to failed/'],'Keeps the failed attempt’s logs for inspection. Never combine files from two attempts.',['arena/experiment/cleanup.py','output/failed/<experiment_name>_<attempt>/']],
fail:[696,646,216,72,'Clean up',['Copy logs, delete machines'],'A failure before or during the attack ends the attempt. The Arena still copies what logs it can and deletes the machines.',['arena/experiment/cleanup.py']],
stop:[956,646,216,72,'Give up',['Ends as Error'],'When no retries are left, or when the machines could not be deleted. The Arena never builds on top of a network that is only half deleted.',['arena/experiment/cleanup.py']]
};
const E={
a1:['M120 222V166'],a2:['M132 126H205V222'],a3:['M262 262H278'],
a4:['M335 302V398H408'],a5:['M465 438V534H538'],a6:['M595 302V494'],
a7:['M652 534H725V302'],a8:['M725 222V166'],a9:['M782 126H798'],
b1:['M855 166V358'],b2:['M912 126H985V222'],
b3:['M912 398H928'],b4:['M912 534H928'],b5:['M1042 262H1058'],b6:['M1042 398H1100V302'],b7:['M1042 534H1132V302'],b8:['M1115 222V166'],
f1:['M855 574V646','an attempt can fail at any stage',845,604,'end'],f2:['M696 682H652'],f3:['M422 682H378'],f4:['M148 682H120V302'],f5:['M912 682H956']
};
const S=[
['Wait for room','The environment reports the size of every machine, and the run waits until they all fit. Time spent here does not count toward the time limits.','Queued','size wait','a1'],
['Build and configure','The environment creates the machines and network, sets up the hosts, and issues a separate key for each side.','Deploying, Deployed, Configuring, then Configured','build conf','a2 a3'],
['Prepare attacker','The attacker plugin prepares its foothold and reports ready. Nothing is attacked yet.','Configured','aset','a4'],
['Prepare defender','The environment opens the ports that the defender declared. The defender is armed, and then its program starts. An undefended run skips this stage.','Configured','ports dset','a5 a6'],
['Pass the last gate','If the experiment asks for it, Internet access is cut off. Then the Arena checks both sides once more. This is the last moment at which an attack can be prevented from starting.','Configured','seal check','a7 a8'],
['Run the experiment','The attack starts, and a defender must keep running until it is over. The Arena watches the defender and the clock.','Running','watch atk dfd','a9 b1'],
['Collect and tear down','Both sides stop, and every log is copied while the machines still exist. Only then are the machines deleted.','Running until the machines are gone','coll alog dlog down','b2 b3 b4 b5 b6 b7'],
['Certify the run','The Arena checks that the run kept every guarantee. That makes the run valid. It does not mean that the attack succeeded.','Finished or TimedOut if certified, Error if not','cert','b8'],
['Retry a failure','A failed attempt is cleaned up and set aside, and the run starts again from nothing. Without a clean teardown there is no retry.','Retrying, or Error when no retry follows','fail aside again stop size','f1 f2 f3 f4 f5']
];
const more={
wait:'Arena scheduling',conf:'Isolation guarantees',ports:'Isolation guarantees#trust-boundaries',seal:'Isolation guarantees#block-internet-access',
cert:'Valid experiments',coll:'Inspect results',again:'Arena scheduling#after-a-failure',aset:'Attacker plugin',dset:'Defender plugin',down:'Environment plugin'
};
drawDiagram('lifecycle-diagram',{height:740,label:'Stages of an experiment from left to right, with one row each for the Arena, the environment, the attacker and the defender, and a row for what happens when an attempt fails',steps:'Experiment stages',status:'Experiment status in the dashboard: ',zones,N,E,S,more});
}
