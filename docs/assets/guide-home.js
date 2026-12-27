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
const S=[];  // a plain picture, with no steps
const more={};
drawDiagram('guide-home',{height:328,label:'An experiment names three plugins. The Arena builds a network, where an attacker attacks the hosts and a defender protects them, and saves the results',zones,N,E,S,more});
}
