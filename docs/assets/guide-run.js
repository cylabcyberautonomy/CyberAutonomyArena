// The timeline on the page about how a run works. Time goes from left to right. diagram.js draws it.
{
const zones=[[8,8,1184,132,'Orchestration VM: environment plugin'],[8,152,1184,132,'Attacker VM: attacker plugin'],[8,296,1184,132,'Defender VM: defender plugin']];
const N={
size:[20,44,160,80,'Install, measure',['Count the VMs and','CPUs of this run'],'The network builder is downloaded the first time, and reused after that. It works out how many VMs and CPUs this run needs, and creates nothing yet. If you set a limit on VMs or CPUs, the run waits here until it fits.',['arena/environment/capacity.py']],
build:[196,44,160,80,'Build',['Create the VMs, the','network and keys'],'Creates the hosts, the attacker VM, the defender VM if there is a defender, and a gateway VM that SSH goes through. Then it installs software on them, and gives the attacker and the defender different SSH keys.',['arena/environment/plugins/base.py']],
ai:[372,188,160,80,'Install',['Download the tool','and set it up'],'The Arena copies the plugin to the attacker VM, and it installs its tool there. Then it waits for the signal to attack.',['arena/attacker/plugins/base.py']],
di:[548,332,120,80,'Install',['Download and','set up'],'The Arena copies the plugin to the defender VM, and it installs its tool there. It may also change the hosts, for example to add decoys or monitoring. The Arena waits until the plugin reports that its defense is in place.',['arena/defender/plugins/base.py']],
atk:[734,188,160,80,'Attack',['Until it finishes or','reaches a time limit'],'The attacker works on its own from here. The Arena only watches that it is still running. If the environment has runtime_egress set, Internet access is cut off just before this.',['arena/attacker/plugins/base.py']],
dfd:[684,332,210,80,'Defend',['Starts before the attack,','stops after it'],'If the defender stops during the attack, the Arena stops the attack too, and the attempt fails.',['arena/defender/plugins/base.py']],
hl:[906,44,130,80,'Host logs',['Copied to your','computer'],'What the hosts recorded, such as logins and system logs. If any host’s logs are missing, the run is not valid.',['output/<experiment_name>/environment/']],
al:[906,188,130,80,'Save logs',['Copied to your','computer'],'What the attacker recorded, such as its commands and its conversation with an AI model.',['output/<experiment_name>/attacker/']],
dl:[906,332,130,80,'Save logs',['Copied to your','computer'],'What the defender recorded, such as its alerts and the actions it took.',['output/<experiment_name>/defender/']],
end:[1052,44,128,80,'Delete',['Every VM built','for this run'],'Deletes the network and its VMs, and then checks with the cloud that nothing is left. Set teardown to false to keep the VMs. The orchestration VM is not part of the run, so it stays.',['arena/experiment/cleanup.py']]
};
const E={
a:['M180 84H196'],b:['M276 124V228H372'],c:['M452 268V372H548'],d:['M668 372H684'],e:['M709 332V228H734','defender first',702,222,'end'],
f:['M814 188V84H906'],g:['M894 228H906'],h:['M894 372H906'],i:['M1036 84H1052'],j:['M1036 228H1116V124'],k:['M1036 372H1116V124']
};
const S=[
['Measure','The environment plugin works out how many VMs and CPUs the run needs. The run waits if that is over your limits.','Queued','size',''],
['Build','The environment plugin creates the VMs and sets them up.','Deploying, Deployed, then Configuring','build','a'],
['Install attacker','The attacker is installed on its new VM. It does not attack yet.','Configured','ai','b'],
['Install defender','The defender is installed on its new VM and starts defending. A run without a defender skips this.','Configured','di','c'],
['Attack','The attack starts once the defender is running. The defender is stopped only after the attack is over.','Running','atk dfd','d e'],
['Save and delete','The logs of the hosts, attacker and defender are copied first. Then the VMs are deleted.','Running, then Finished, TimedOut, Blocked or Error','hl al dl end','f g h i j k']
];
const more={size:'3. Schedule and monitor',build:'Environment contract',ai:'Attacker contract',di:'Defender contract',end:'Inspect results'};
drawDiagram('guide-run',{height:436,label:'A timeline with one row for each VM. The environment plugin measures and builds the network, the attacker is installed, the defender is installed and starts, the attack runs while the defender runs, then all logs are saved, and last the VMs are deleted',steps:'Stages of a run',status:'Status: ',zones,N,E,S,more});
}
