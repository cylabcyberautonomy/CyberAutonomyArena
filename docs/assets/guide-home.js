// The diagram on the home page. diagram.js draws it.
{
const zones=[[684,8,330,312,'One network, built for this run']];
const N={
file:[24,122,170,84,'Experiment',['Names the plugins','to use'],'A short file or form. It names an environment, an attacker and, if you want one, a defender.',['config/experiments/']],
arena:[244,122,170,84,'Arena',['Queues the run and','starts each plugin'],'The Arena Manager, a program that you run on your computer.',['arena/experiment/execution.py']],
env:[464,122,170,84,'Environment',['Builds the network,','deletes it at the end'],'A plugin. It runs outside the network that it builds.',['arena/environment/plugins/']],
atk:[700,46,152,84,'Attacker',['Attacks the hosts','from its own VM'],'A plugin. It is given access to its own VM only.',['arena/attacker/plugins/']],
def:[700,216,152,84,'Defender',['Optional. Defends','from its own VM'],'A plugin. It is running before the attack starts.',['arena/defender/plugins/']],
hosts:[884,131,116,66,'Hosts',['The targets'],'The machines of the network that you chose.',['arena/environment/plugins/mhbench/']],
res:[1050,122,126,84,'Results',['Status and logs'],'Copied to your computer before the network is deleted.',['output/<experiment_name>/']]
};
const E={
a:['M194 164H244'],b:['M414 164H464'],c:['M634 164H684','builds',659,154,'middle'],
d:['M852 88H942V131','attacks',897,78,'middle'],e:['M852 258H942V197','defends',897,278,'middle'],f:['M1014 164H1050']
};
const S=[];  // a plain picture, with no steps
const more={};
drawDiagram('guide-home',{height:328,label:'An experiment names its plugins. The Arena starts the environment plugin, which builds a network. In it, an attacker attacks the hosts and an optional defender defends them. The results are saved',zones,N,E,S,more});
}
