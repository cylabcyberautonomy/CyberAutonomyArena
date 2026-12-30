// The grid on the page about how a run works: one column for each stage, one row for each VM. diagram.js draws it.
// It has no arrows. The columns already show the order.
{
const zones=[[8,8,1184,132,'Orchestration VM: environment plugin'],[8,152,1184,132,'Attacker VM: attacker plugin'],[8,296,1184,132,'Defender VM: defender plugin']];
const N={
size:[20,44,158,80,'1. Measure',['Count the VMs and','CPUs it needs'],'The network builder is downloaded the first time, and reused after that. It works out how many VMs and CPUs this run needs, and creates nothing yet. If you set a limit on VMs or CPUs, the run waits here until it fits.',['arena/environment/capacity.py']],
build:[187,44,158,80,'2. Build',['Create the VMs,','network and keys'],'Creates the hosts, the attacker VM, the defender VM if there is a defender, and a gateway VM that SSH goes through. Then it installs software on them, and gives the attacker and the defender different SSH keys.',['arena/environment/plugins/base.py']],
ai:[354,188,158,80,'3. Install',['Download the tool','and set it up'],'The Arena copies the plugin to the attacker VM, and it installs its tool there. Then it waits for the signal to attack.',['arena/attacker/plugins/base.py']],
di:[521,332,158,80,'4. Install',['Set up its tool and','start defending'],'The Arena copies the plugin to the defender VM, and it installs its tool there. It may also change the hosts, for example to add decoys or monitoring. The Arena waits until the plugin reports that its defense is in place.',['arena/defender/plugins/base.py']],
atk:[688,188,158,80,'5. Attack',['Until it finishes or','hits a time limit'],'The defender is already running. The attacker works on its own from here. The Arena only watches that it is still running. If the environment has runtime_egress set, Internet access is cut off just before this.',['arena/attacker/plugins/base.py']],
dfd:[688,332,158,80,'5. Defend',['Keep defending until','the attack is over'],'If the defender stops during the attack, the Arena stops the attack too, and the attempt fails.',['arena/defender/plugins/base.py']],
hl:[855,44,158,80,'6. Save logs',['From the hosts'],'What the hosts recorded, such as logins and system logs. The environment plugin copies them. If any host’s logs are missing, the run is not valid.',['output/<experiment_name>/environment/']],
al:[855,188,158,80,'6. Save logs',['From the attacker'],'What the attacker recorded, such as its commands and its conversation with an AI model.',['output/<experiment_name>/attacker/']],
dl:[855,332,158,80,'6. Save logs',['From the defender'],'What the defender recorded, such as its alerts and the actions it took.',['output/<experiment_name>/defender/']],
end:[1022,44,158,80,'7. Delete',['Every VM built','for this run'],'Deletes the network and its VMs, and then checks with the cloud that nothing is left. Set teardown to false to keep the VMs. The orchestration VM is not part of the run, so it stays.',['arena/experiment/cleanup.py']]
};
const E={
};
const S=[
['Measure','The environment plugin works out how many VMs and CPUs the run needs. The run waits if that is over your limits.','Queued','size',''],
['Build','The environment plugin creates the VMs and sets them up.','Deploying, Deployed, then Configuring','build',''],
['Install attacker','The attacker is installed on its new VM. It does not attack yet.','Configured','ai',''],
['Install defender','The defender is installed on its new VM and starts defending. A run without a defender skips this.','Configured','di',''],
['Attack','The attacker attacks while the defender defends. The defender is stopped only after the attack is over.','Running','atk dfd',''],
['Save logs','The logs of the hosts, the attacker and the defender are copied to your computer.','Running','hl al dl',''],
['Delete','The environment plugin deletes every VM of the run. Then the run gets its final status.','Running, then Finished, TimedOut, Blocked or Error','end','']
];
const more={size:'3. Schedule and monitor',build:'Environment contract',ai:'Attacker contract',di:'Defender contract',end:'Inspect results'};
drawDiagram('guide-run',{height:436,label:'A grid with one column for each stage and one row for each VM. The environment plugin measures and builds the network, the attacker is installed, the defender is installed and starts, the attack runs while the defender runs, then all logs are saved, and last the VMs are deleted',steps:'Stages of a run',status:'Status: ',zones,N,E,S,more});
}
