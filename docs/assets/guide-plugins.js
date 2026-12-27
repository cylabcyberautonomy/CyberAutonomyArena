// The diagram on the plugins page. diagram.js draws it.
{
const zones=[[8,8,232,430,'GitHub repositories'],[330,8,862,430,'Your cloud'],[640,46,536,376,'Network for one run','z2']];
const N={
ga:[24,72,200,92,'Attack tool',['For example CAI,','Incalmo or Sliver'],'Named in the attacker plugin’s setup.yaml, with the exact commit to install.',['arena/attacker/plugins/cai/example_setup.yaml']],
ge:[24,192,200,92,'Network builder',['MHBench'],'Named in the environment plugin’s setup.yaml. MHBench is the one that the Arena ships, for Google Cloud and OpenStack.',['arena/environment/plugins/mhbench/example_setup.yaml']],
gd:[24,312,200,92,'Defense tool',['For example Vigil,','Perry or Velociraptor'],'Named in the defender plugin’s setup.yaml, with the exact commit to install.',['arena/defender/plugins/vigil/example_setup.yaml']],
orch:[346,192,200,92,'Orchestration VM',['You provide it once'],'It holds the login for your cloud, so it can create and delete VMs. All your runs share it.',['arena/environment/remote.py']],
atk:[656,80,220,84,'Attacker VM',['Where the attack starts'],'Created for each run, at the size that the attacker plugin asks for.',['arena/attacker/env_spec.py']],
def:[656,320,220,84,'Defender VM',['Only with a defender'],'Created for each run, at the size that the defender plugin asks for. The attacker is not told about it.',['arena/defender/env_spec.py']],
hosts:[940,192,220,92,'Hosts',['The machines to attack','and protect'],'The network’s own machines. Which ones there are depends on the network that you choose.',['arena/environment/plugins/mhbench/']]
};
const E={
ie:['M224 238H346','install',285,228,'middle'],b:['M546 238H640','builds',593,228,'middle'],
ia:['M224 118H656','install',285,108,'middle'],at:['M876 122H1050V192','attacks',960,112,'middle'],
id:['M224 358H656','install',285,348,'middle'],de:['M876 362H1050V284','protects',960,382,'middle']
};
const S=[
['Environment plugin','Installed on the orchestration VM. It builds the network: the hosts, the attacker VM, the defender VM, and a separate SSH key for each side. Afterwards it deletes them all.','At minimum: create the VMs and keys, save the hosts’ logs, and delete everything.','ge orch','ie b'],
['Attacker plugin','Installed on the attacker VM. It attacks the hosts from there.','At minimum: get ready, attack, and exit when done.','ga atk','ia at'],
['Defender plugin','Installed on the defender VM. It watches and protects the hosts from there. An experiment can leave it out.','At minimum: be ready before the attack, and keep running until it is stopped.','gd def','id de']
];
const more={ge:'Environment contract',ga:'Attacker contract',gd:'Defender contract',orch:'2. How a run works',atk:'2. How a run works',def:'2. How a run works'};
drawDiagram('guide-plugins',{height:446,label:'Three repositories on GitHub. The network builder is installed on the orchestration VM and builds the network for a run. The attack tool is installed on the attacker VM and the defense tool on the defender VM, both inside that network',steps:'Kinds of plugin',zones,N,E,S,more});
}
