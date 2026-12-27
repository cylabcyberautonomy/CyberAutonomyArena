// The diagram on the plugins page. diagram.js draws it.
{
const zones=[[8,8,256,400,'In the Arena repository'],[328,8,216,400,'On GitHub'],[608,8,236,400,'Runs on'],[908,8,284,400,'What it sets up']];
const N={
pe:[24,46,224,92,'Environment plugin',['An adapter, and a','link to a repository'],'The adapter tells MHBench which network to build and gives the Arena what the other two plugins need to get in.',['arena/environment/plugins/mhbench/plugin.py','arena/environment/plugins/mhbench/example_setup.yaml']],
pa:[24,166,224,92,'Attacker plugin',['An adapter, and a','link to a repository'],'The adapter installs the tool, starts it, and copies its logs.',['arena/attacker/plugins/cai/plugin.py','arena/attacker/plugins/cai/example_setup.yaml']],
pd:[24,286,224,92,'Defender plugin',['An adapter, and a','link to a repository'],'The adapter installs the tool, waits until it can really defend, starts it, and copies its logs.',['arena/defender/plugins/vigil/plugin.py','arena/defender/plugins/vigil/example_setup.yaml']],
ge:[344,46,184,92,'MHBench',['Builds networks from','a description'],'The one environment that the Arena ships. It works on Google Cloud and OpenStack.',['arena/environment/plugins/mhbench/example_setup.yaml']],
ga:[344,166,184,92,'CAI',['An AI agent that','attacks. One example'],'Other attacker plugins point to other repositories, such as Incalmo or Sliver.',['arena/attacker/plugins/cai/example_setup.yaml']],
gd:[344,286,184,92,'Vigil',['An AI security team.','One example'],'Other defender plugins point to other repositories, such as Perry or Velociraptor.',['arena/defender/plugins/vigil/example_setup.yaml']],
ve:[624,46,204,92,'Orchestration VM',['You provide it. All','your runs share it'],'It holds the login for your cloud, so it can create and delete VMs. The attacker and defender are never installed here.',['arena/environment/remote.py']],
va:[624,166,204,92,'Attacker VM',['Created for each run'],'The environment plugin creates it at the size that the attacker asks for. It is the only machine that the attacker starts with.',['arena/attacker/env_spec.py']],
vd:[624,286,204,92,'Defender VM',['Created for each run,','if there is a defender'],'The environment plugin creates it at the size that the defender asks for. The attacker is not told about it.',['arena/defender/env_spec.py']],
se:[924,46,252,92,'The network',['Hosts, the attacker and','defender VMs, and SSH keys'],'Everything else happens inside this network. Each side gets a key that opens only its own machines.',['arena/environment/plugins/base.py']],
sa:[924,166,252,92,'The attack',['The tool, its settings and','any server it controls'],'Some attackers also start a command server here, which the machines they break into connect back to.',['arena/attacker/plugins/base.py']],
sd:[924,286,252,92,'The defense',['Detection, decoys or','active response'],'What it sets up depends on the tool: some watch for alerts, some plant decoys, and some restore hosts.',['arena/defender/plugins/base.py']]
};
const E={
e1:['M248 92H344'],e2:['M528 92H624'],e3:['M828 92H924'],
a1:['M248 212H344'],a2:['M528 212H624'],a3:['M828 212H924'],
d1:['M248 332H344'],d2:['M528 332H624'],d3:['M828 332H924']
};
const S=[
['Any plugin','The adapter links to a GitHub repository at one exact commit. For each run, the Arena makes sure that this commit is installed on the VM where the tool belongs, and then calls the adapter’s methods there.','Same pattern for all three.','pe pa pd ge ga gd ve va vd se sa sd','e1 e2 e3 a1 a2 a3 d1 d2 d3'],
['Environment','Builds the network: the hosts to attack, the attacker and defender VMs, and a separate SSH key for each side. It also saves the hosts’ logs and deletes everything at the end.','Required.','pe ge ve se','e1 e2 e3'],
['Attacker','Attacks the hosts from its own VM, until it finishes or reaches the time limit.','Required.','pa ga va sa','a1 a2 a3'],
['Defender','Protects the hosts from its own VM. It is ready before the attack starts, and it runs until the attack is over.','Optional.','pd gd vd sd','d1 d2 d3']
];
const more={pe:'Environment contract',pa:'Attacker contract',pd:'Defender contract',ve:'2. How a run works',va:'2. How a run works',vd:'2. How a run works'};
drawDiagram('guide-plugins',{height:416,label:'Three rows, one for each kind of plugin. Each goes from an adapter in the Arena repository, to a GitHub repository, to the VM where it runs, to what it sets up',steps:'Kinds of plugin',zones,N,E,S,more});
}
