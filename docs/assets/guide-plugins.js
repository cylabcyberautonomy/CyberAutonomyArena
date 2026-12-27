// The diagram on the plugins page. diagram.js draws it.
{
const zones=[[8,8,232,430,'GitHub repositories'],[330,8,862,430,'Your cloud'],[640,46,536,376,'Network for one run','z2']];
const N={
ga:[24,72,200,92,'Attack tool',['For example CAI,','Incalmo or Sliver'],'An existing program that attacks, often an AI agent. The attacker plugin’s setup.yaml names its repository and the exact commit to install.',['arena/attacker/plugins/cai/example_setup.yaml']],
ge:[24,192,200,92,'Network builder',['MHBench'],'A program that creates networks of VMs. MHBench is the only one so far, and works on Google Cloud and OpenStack. The environment plugin’s setup.yaml names its repository and commit.',['arena/environment/plugins/mhbench/example_setup.yaml']],
gd:[24,312,200,92,'Defense tool',['For example Vigil,','Perry or Velociraptor'],'An existing program that detects, tricks or stops attackers. The defender plugin’s setup.yaml names its repository and the exact commit to install.',['arena/defender/plugins/vigil/example_setup.yaml']],
orch:[346,192,200,92,'Orchestration VM',['You create this one'],'A Linux VM that you create before your first run. It needs permission to create and delete VMs in your cloud. All your runs share it. It can be set to delete itself when it is idle, and then you create it again.',['arena/environment/remote.py','arena/orchestration.py']],
atk:[656,80,220,84,'Attacker VM',['Where the attack starts'],'Built for each run, at the size that the attacker plugin asks for. The attacker’s SSH key opens this VM and no other.',['arena/attacker/plugins/base.py']],
def:[656,320,220,84,'Defender VM',['Only with a defender'],'Built for each run, at the size that the defender plugin asks for. Its SSH key opens this VM and the hosts. The attacker is not told that this VM exists.',['arena/defender/plugins/base.py']],
hosts:[940,192,220,92,'Hosts',['The machines to attack','and defend'],'The machines that play the victim, such as web servers and databases. The environment’s config selects the network, and that decides which hosts there are.',['arena/environment/plugins/mhbench/']]
};
const E={
ie:['M224 238H346','install',285,228,'middle'],b:['M546 238H640','builds',593,228,'middle'],
ia:['M224 118H656','install',285,108,'middle'],at:['M876 122H1050V192','attacks',960,112,'middle'],
id:['M224 358H656','install',285,348,'middle'],de:['M876 362H1050V284','defends',960,382,'middle']
};
const S=[
['Environment plugin','Installed on the orchestration VM. It builds the network with all its VMs, and gives the attacker and the defender different SSH keys. After the run, it deletes the network.','At minimum: create the VMs and keys, save the hosts’ logs, and delete everything.','ge orch','ie b'],
['Attacker plugin','Installed on the attacker VM. It attacks the hosts from there, and has to find its own way into them.','At minimum: get ready, attack, exit with code 0 when done, and save its logs.','ga atk','ia at'],
['Defender plugin','Installed on the defender VM. From there it can also install things on the hosts. Depending on the tool, it detects, tricks or stops the attacker. An experiment can leave it out.','At minimum: be ready before the attack, keep running until it is stopped, and save its logs.','gd def','id de']
];
const more={ge:'Environment contract',ga:'Attacker contract',gd:'Defender contract',orch:'2. How a run works',atk:'2. How a run works',def:'2. How a run works'};
drawDiagram('guide-plugins',{height:446,label:'Three repositories on GitHub. The network builder is installed on the orchestration VM and builds the network for a run. The attack tool is installed on the attacker VM and the defense tool on the defender VM, both inside that network',steps:'Kinds of plugin',zones,N,E,S,more});
}
