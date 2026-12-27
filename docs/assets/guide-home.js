// The diagram on the home page. diagram.js draws it.
{
const zones=[[520,8,420,312,'One network, built for this run']];
const N={
file:[24,122,190,84,'Experiment',['Names the three','plugins to use']  ,'A short file or form. It names an environment, an attacker and, if you want one, a defender.',['config/experiments/']],
arena:[272,122,190,84,'Arena',['Queues it, then','runs each stage'],'A program on your computer. It downloads each plugin to the right VM and tells it when to act.',['arena/experiment/execution.py']],
env:[540,46,380,72,'Environment',['Builds this network and the hosts in it'],'A plugin. It creates every VM in the network, and deletes them at the end.',['arena/environment/plugins/']],
atk:[540,220,170,84,'Attacker',['Attacks the hosts','from its own VM'],'A plugin. It gets one VM to start from and has to break into the rest.',['arena/attacker/plugins/']],
def:[750,220,170,84,'Defender',['Protects the hosts','from its own VM'],'A plugin. It is optional, and it is always ready before the attack starts.',['arena/defender/plugins/']],
res:[1000,122,176,84,'Results',['Status and logs'],'Copied to your computer before the network is deleted.',['output/<experiment_name>/']]
};
const E={
a:['M214 164H272'],b:['M462 164H520'],c:['M625 220V118','attacks',635,174,'start'],d:['M835 220V118','protects',845,174,'start'],e:['M940 164H1000']
};
const S=[
['Plugins','The environment, attacker and defender are plugins. Each one is a security tool from its own GitHub repository, plus a small adapter that lets the Arena run it.','Read more in 1. Plugins.','env atk def','c d'],
['How a run works','The Arena builds a network, installs the attacker and defender on VMs inside it, runs the attack, and saves the logs.','Read more in 2. How a run works.','arena env atk def res','b c d e'],
['Schedule and monitor','You submit experiments. The Arena queues them, runs as many as fit within your limits, and shows you their progress.','Read more in 3. Schedule and monitor.','file arena res','a b e']
];
const more={file:'3. Schedule and monitor',arena:'2. How a run works',env:'1. Plugins',atk:'1. Plugins',def:'1. Plugins',res:'3. Schedule and monitor'};
drawDiagram('guide-home',{height:328,label:'An experiment names three plugins. The Arena builds a network, where an attacker attacks the hosts and a defender protects them, and saves the results',steps:'Parts of this guide',zones,N,E,S,more});
}
