// The limits on the scheduling page. Each column is a stage, and each bar is a limit that an experiment holds. diagram.js draws it.
{
const zones=[[8,8,128,470,'Get a slot'],[140,8,128,470,'Fit in'],[272,8,128,470,'Wait to build'],[404,8,128,470,'Create VMs'],[536,8,128,470,'Configure'],[668,8,128,470,'Prepare'],[800,8,128,470,'Attack'],[932,8,128,470,'Collect'],[1064,8,128,470,'Delete']];
const N={
act:[146,48,1040,60,'Active experiment',['25 at once, max_active_experiments'],'Taken first and given back last, after the machines are deleted. Set it to 1 to run experiments one at a time.',['arena/experiment/scheduling.py','arena/experiment/gates.py']],
vms:[278,118,908,60,'Machines',['No limit unless you set max_active_vms or max_active_cpus'],'Every machine of the run counts from the moment the run is admitted until the cloud has deleted it. This protects the cloud’s quota.',['arena/environment/capacity.py']],
clock:[410,188,776,60,'Time limit of the attempt',['6 hours, experiment_timeout_seconds'],'Starts when machines are created, so waiting in line does not count. When it runs out, everything is deleted and the run is not retried.',['arena/experiment/scheduling.py']],
dep:[410,258,116,60,'Build slot',['10 at once'],'The setting is max_deployed. It is kept until configuring starts, so machines are not created faster than they can be configured.',['arena/experiment/execution.py']],
atk:[806,258,116,60,'Attack limit',['None by default'],'The setting is attacker_timeout_seconds. The run then ends as TimedOut, which can still be a valid result.',['arena/experiment/processes.py']],
make:[410,328,116,60,'Create',['3 at once'],'The setting is max_concurrent_openstack_ops, on every cloud. A defender that adds or rebuilds a host during the attack also takes one of these slots.',['arena/experiment/execution.py','arena/env_action_server.py']],
conf:[542,328,116,60,'Configure',['5 at once'],'The setting is max_concurrent_configures.',['arena/experiment/execution.py']],
arm:[674,328,116,60,'Arm defender',['Same 5 slots'],'Arming a defender takes a max_concurrent_configures slot again, because it works on the hosts just as configuring does.',['arena/experiment/execution.py']],
coll:[938,328,116,60,'Copy logs',['2 at once'],'The setting is max_concurrent_collects. It covers the hosts’ logs, which can be large.',['arena/experiment/cleanup.py']],
docker:[674,398,116,60,'Docker setup',['2 at once'],'The setting is max_concurrent_attacker_setups. Only attackers with requires_docker take a slot. Others are prepared at once.',['arena/experiment/execution.py']]
};
const E={};
const S=[
['Get a slot','The run waits until fewer than max_active_experiments are active. The highest priority goes first.','Queued','act',''],
['Fit in','The environment reports every machine that the run needs. The run waits until they fit within the limits, if you set any.','Queued','vms',''],
['Build','The run waits for a build slot, then for one of the few slots that create machines. Its clock starts when it gets the second one.','Queued, then Deploying','dep make clock',''],
['Configure','As soon as it may configure its hosts, the run gives its build slot to the next one.','Deployed, then Configuring','conf',''],
['Prepare','The attacker is prepared first, then the defender is armed.','Configured','docker arm',''],
['Attack','No slot is needed. Only the time limits apply.','Running','atk clock',''],
['Clean up','Logs are copied a few runs at a time. Deleting machines never waits, and frees the machines and the slot for the next run.','Running, until the machines are gone','coll vms act','']
];
const more={vms:'Environment plugin',clock:'Lifecycle',atk:'Lifecycle',arm:'Defender plugin',docker:'Attacker plugin',make:'Defender plugin'};
drawDiagram('scheduling-diagram',{height:486,label:'Nine stages from left to right, with a bar for each limit that spans the stages in which an experiment holds it',steps:'Limits in the order an experiment meets them',status:'Status: ',zones,N,E,S,more});
}
