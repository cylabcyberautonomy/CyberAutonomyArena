// The diagram on the experiment model page. Edit its boxes, arrows and steps here. diagram.js draws it.
{
const zones=[[8,8,240,446,'Experiment specification'],[300,8,616,564,'Experiment run'],[968,8,224,564,'After the run'],[316,150,584,406,'Attempt','z2'],[328,294,276,138,'Given to the attacker'],[612,294,276,138,'Given to the defender'],[8,640,908,112,'More runs, each with its own name, status, machines and results']];
// id:[x,y,w,h,title,subtitle lines,description,code paths]
const N={
name:[24,46,208,64,'Name and trial',['Labels one run'],'Every run needs a name of its own. The trial number can label repeated runs, but it does not make them one run.',['arena/experiment/models.py']],
env:[24,190,208,64,'Environment',['Plugin, config, topology'],'Required. Selects the plugin that builds the network, and its config. The topology is a separate file that describes the network to deploy.',['arena/environment/plugins/','docs/plugins/environment.md']],
atk:[24,278,208,64,'Attacker',['Plugin and config'],'Required. Selects the attacking system and its options, such as its strategy or model.',['arena/attacker/plugins/','docs/plugins/attacker.md']],
def:[24,366,208,64,'Defender (optional)',['Plugin and config'],'Selects the defending system and its options. Without one, no defender box is built and the attacker runs unopposed.',['arena/defender/plugins/','docs/plugins/defender.md']],
old:[316,46,584,64,'Earlier failed attempt',['Its machines are deleted and its files are set aside'],'When an attempt fails before or during the attack, the Arena deletes its machines and moves its folder to failed/. It then starts again, up to max_retries times. Never combine files from two attempts.',['arena/experiment/cleanup.py']],
rng:[328,190,560,64,'Deployed environment',['The network and machines built for this attempt only'],'The environment plugin builds it from the topology, issues a separate key for each side, and deletes it afterwards. Its machines include the attacker’s foothold and, in a defended run, the defender box.',['arena/environment/plugins/base.py']],
as:[334,328,128,92,'Run spec',['Objective','and foothold'],'What the attacking agent acts on. It does not describe the rest of the network, because discovering that is the attacker’s job. It contains no keys.',['arena/attacker/env_spec.py']],
aa:[470,328,128,92,'Setup access',['Scoped key','and route'],'What the attacker plugin needs to install itself. Its key opens the foothold and nothing else.',['arena/attacker/env_spec.py']],
ds:[618,328,128,92,'Run spec',['Objective, box','and hosts'],'What the defending system acts on: its objective, its own box, and the hosts and subnets that it protects. It contains no keys.',['arena/defender/env_spec.py']],
da:[754,328,128,92,'Setup access',['Scoped key','and routes'],'What the defender plugin needs to install itself and to act. Its key opens the defender box and the hosts that it protects.',['arena/defender/env_spec.py']],
ap:[328,476,276,64,'Attacker plugin',['Runs on the foothold'],'Translates the Arena’s common steps into its own agent and tools. It works the same whichever defender it meets.',['arena/attacker/plugins/base.py']],
dp:[612,476,276,64,'Defender plugin',['Runs on the defender box'],'Must be armed and running before the attack starts. Leave it out of the specification to run without a defender.',['arena/defender/plugins/base.py']],
rec:[984,46,192,84,'Runtime record',['Status, certified and','the time of each stage'],'Says how the run ended and whether it kept every guarantee that the Arena checks. Its outcome says whether the attacker met its objective if the environment can judge that, and unknown otherwise. MHBench does not judge it yet.',['arena/experiment/results.py','arena/experiment/guarantees.py','output/<experiment_name>/experiment/experiment_result.json']],
host:[984,180,192,84,'Host logs',['What the machines','recorded'],'Collected from the environment’s hosts before they are deleted. Use them to check what the agents claim.',['output/<experiment_name>/environment/environment/<host>/']],
score:[984,318,192,92,'Your scoring',['Did a side reach its','goal? You decide how'],'Even with an outcome in the record, the Arena has no universal success metric. Your study defines the goals and how to judge them from the evidence.',['docs/understand/results.md']],
logs:[984,466,192,84,'Agent logs',['What each side','reported'],'The output of the attacker and defender programs. A claim in these logs is not proof that an action worked.',['output/<experiment_name>/attacker/','output/<experiment_name>/defender/']],
trial:[24,678,280,60,'Another trial',['Same choices, new name'],'A repeat is a separate execution on newly built machines. Use repeats when outcomes vary from run to run.',['config/experiments/']],
swap:[320,678,280,60,'Another defender',['Same environment and attacker'],'Change one choice and hold the others constant, so that a difference can be traced to it. Keep the objective, time limits and scoring the same too.',['config/experiments/']],
none:[616,678,284,60,'No defender',['Same environment and attacker'],'The undefended baseline. It shows what the attacker does in this environment when nothing opposes it.',['config/experiments/']]
};
const E={
e1:['M232 222H328'],e2:['M232 310H284V508H328'],e3:['M232 398H268V596H750V540'],
rt:['M608 110V150','retry from nothing',620,135,'start'],
i1:['M466 254V294'],i2:['M750 254V294'],
u1:['M398 420V476','acts on',408,460,'start'],u2:['M534 420V476','for setup',544,460,'start'],u3:['M682 420V476','acts on',692,460,'start'],u4:['M818 420V476','for setup',828,460,'start'],
o1:['M916 88H984'],o2:['M888 222H984'],o3:['M888 508H984'],o4:['M466 540V564H940V520H984'],
j1:['M1080 264V318'],j2:['M1080 466V410'],
again:['M128 454V640','submit again',138,550,'start']
};
const S=[
['Choose a matchup','You select three systems independently: an environment, an attacker and, if you want one, a defender. Each choice is a plugin and its configuration.','A specification is an input. It has no status or results of its own.','name env atk def',''],
['Start a run','A run is one execution of the specification. The environment plugin builds a network for it, and the attacker and defender plugins each start on their own machine.','A run has its own status, times, machines, logs and result.','env atk def rng ap dp','e1 e2 e3'],
['Inform each side','The environment gives each side two things. The run spec says what to act on. Setup access lets the plugin install itself, with a key that opens only its own side’s machines.','The two sides see the same network differently.','rng as aa ds da ap dp','i1 i2 u1 u2 u3 u4'],
['Retry a failure','If an attempt fails before or during the attack, the Arena deletes its machines and starts again from nothing. A run whose attack completed is never repeated automatically.','Several attempts are still one run.','old rng ap dp','rt'],
['Read the result','The run leaves a runtime record, the hosts’ logs and the agents’ logs. The Arena certifies that the run was valid. You decide what it shows.','Finished does not mean that the attack succeeded.','rec host logs score','o1 o2 o3 o4 j1 j2'],
['Compare runs','Submit again to repeat a matchup, or change one choice and hold the rest constant. The Arena does not need to know how the systems that you swap are built.','Every repeat or variation is a separate run.','name env atk def trial swap none','again']
];
const more={
old:'Lifecycle#failure-and-retries',rng:'Architecture',as:'Isolation and access',aa:'Isolation and access',ds:'Isolation and access',
da:'Isolation and access',ap:'Lifecycle',dp:'Lifecycle#the-defender-readiness-gate',rec:'Results and evidence',host:'Results and evidence',
score:'Results and evidence',logs:'Results and evidence',swap:'Results and evidence#compare-runs-responsibly'
};
drawDiagram('experiment-model',{height:760,label:'A specification selects an environment, an attacker and an optional defender. A run executes it in one or more attempts, and leaves a record and logs that you score. More runs repeat it or change one choice',steps:'Parts of the experiment model',zones,N,E,S,more});
}
