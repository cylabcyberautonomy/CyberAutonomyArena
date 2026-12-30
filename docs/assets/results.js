// The diagram on the results and evidence page. Edit its boxes, arrows and steps here. diagram.js draws it.
{
const zones=[[8,8,210,574,'Who recorded it'],[262,8,266,574,'What it left behind'],[572,8,266,574,'What to ask'],[882,8,310,574,'What you can report']];
// id:[x,y,w,h,title,subtitle lines,description,code paths]
const N={
mgr:[24,46,178,166,'Arena',['Knows how the run','went, not whether','an attack was good'],'The Manager drove the run, so it knows the inputs, the stages and how the run ended. It did not watch the network itself.',['arena/experiment/results.py']],
hosts:[24,262,178,80,'Environment hosts',['Independent of','both agents'],'The machines under attack record what happened on them. Neither agent wrote these logs, but a defender can act on these machines, so keep that in mind when you score it.',['arena/environment/plugins/mhbench/collect.py']],
atk:[24,372,178,80,'Attacker',['Reports on itself'],'An agent can be wrong about what it achieved, or say that something worked when it did not.',['arena/attacker/plugins/base.py']],
def:[24,482,178,80,'Defender',['Reports on itself'],'Its reports show what it noticed and tried. They do not show what it missed.',['arena/defender/plugins/base.py']],
cfg:[278,46,234,72,'Submitted input',['Plugins and settings'],'What the Arena recorded as the input. It cannot show that something outside the file, such as a model endpoint, was unchanged.',['output/<experiment_name>/experiment/experiment_config.json']],
rec:[278,140,234,72,'Runtime record',['Status, certified, outcome'],'How the run ended, whether it was certified, what broke if not, and the time of each stage. Its outcome is unknown unless the environment can judge the objective.',['output/<experiment_name>/experiment/experiment_result.json']],
hlog:[278,262,234,80,'Host logs',['The evidence to check','the agents against'],'What the machines recorded, copied before they were deleted. It is incomplete if a sensor failed.',['output/<experiment_name>/environment/environment/<host>/']],
alog:[278,372,234,80,'Attacker logs',['What it says it did'],'What the attacker plugin reported and attempted. They do not prove that an action worked on the target.',['output/<experiment_name>/attacker/']],
dlog:[278,482,234,80,'Defender logs',['What it says it saw'],'What the defender reported seeing and doing. They do not prove that it saw every attack, or that each response worked.',['output/<experiment_name>/defender/']],
q1:[588,46,234,72,'The right matchup?',['Does the input match?'],'Compare the recorded input with the matchup that you meant to run before you read anything else.',['output/<experiment_name>/experiment/experiment_config.json']],
q2:[588,140,234,72,'A valid run?',['Was it certified?'],'Read status, certified and violations together. A certified run kept every guarantee that the Arena checks, such as a defender that ran for the whole attack.',['arena/experiment/guarantees.py']],
q3:[588,262,234,190,'What happened?',['Read the accounts side','by side. Where they','disagree, trust the','machines over an agent’s','own report.'],'A process exit, an alert, an attempted theft and a goal that was really reached are different observations. Keep them apart.',['output/<experiment_name>/']],
q4:[588,482,234,80,'Goal reached?',['The environment’s call,','or yours'],'Only the environment can set the outcome to met or not_met, and it must name the files that show it. MHBench does not judge objectives yet, so its runs say unknown and you judge the evidence yourself.',['arena/experiment/guarantees.py']],
other:[898,140,278,92,'Not certified',['Report it separately,','with the reason'],'Blocked means that the model provider refused. ExperimentTimedOut usually means that a stage got stuck. Error means that a stage failed, or that the attack ended but the run was not valid. None of them is a win for the defender.',['arena/experiment/models.py']],
score:[898,372,278,80,'Your score',['By rules you set beforehand'],'The Arena has no universal success metric. State your goals and how you judge them, and use the same rules for every run.',['docs/understand/results.md']],
cmp:[898,482,278,80,'A comparison',['Change one thing, repeat runs'],'Hold the attacker, topology, objective, time limits and scoring constant while you change the defender. Repeat runs when outcomes vary.',['config/experiments/']]
};
const E={
w1:['M202 82H278'],w2:['M202 176H278'],w3:['M202 302H278'],w4:['M202 412H278'],w5:['M202 522H278'],
a1:['M512 82H588'],a2:['M512 176H588'],a3:['M512 302H588'],a4:['M512 412H588'],a5:['M512 522H550V430H588'],
n1:['M705 118V140'],n2:['M705 212V262','yes',715,242,'start'],n3:['M705 452V482'],
no:['M822 176H898','no',860,166,'middle'],sc:['M822 522H860V412H898'],cm:['M1037 452V482']
};
const S=[
['Check the input','First confirm that the recorded input is the matchup that you meant to run.','A result for the wrong matchup is not worth reading further.','mgr cfg q1','w1 a1'],
['Check that it is valid','The runtime record says how the run ended and whether the Arena certified it. Certified means valid. It says nothing about who won.','Read status, certified and violations.','mgr rec q2','w2 a2 n1'],
['Set the others aside','A run that was not certified is not a failed attack. Report it separately, with its reason, and never drop it silently.','Blocked, ExperimentTimedOut and Error mean different things.','rec q2 other','a2 no'],
['Compare the accounts','The agents describe their own work. The hosts recorded what happened on them. Read these side by side, and note any evidence that is missing.','A claim in an agent’s log is not proof.','hosts atk def hlog alog dlog q3','w3 w4 w5 a3 a4 a5 n2'],
['Judge the goal','If the environment can judge the objective, the record’s outcome says met or not_met and names the files that show it. Otherwise it says unknown, and you decide from the evidence.','MHBench does not judge objectives yet.','rec hlog q4','n3'],
['Score the run','Apply your own rules to what the evidence shows. Write the rules down before you look at the results.','The Arena does not define a score.','q4 score','sc'],
['Compare runs','Change one choice, hold the others constant, and repeat. Then a difference can be traced to that choice.','Report uncertified runs beside the scores.','score cmp other','cm']
];
const more={
mgr:'Architecture',hosts:'Isolation and access#trust-boundaries',cfg:'Experiment model',rec:'Inspect results',
q2:'Lifecycle#what-a-finished-run-guarantees',q4:'Inspect results#did-the-attacker-meet-its-objective',
other:'Inspect results#what-each-status-means',cmp:'Experiment model'
};
drawDiagram('results-diagram',{height:590,label:'Evidence from the Arena, the hosts and the two agents leads to four questions, and from there to a score, a comparison or a separate report',steps:'How to read a result',zones,N,E,S,more});
}
