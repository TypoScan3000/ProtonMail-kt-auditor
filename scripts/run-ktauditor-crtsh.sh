#!/bin/bash
KT_MONITOR_STATE_PATH=$HOME/.ktauditor
SCRIPTPATH="$( cd -- "$(dirname "$0")" >/dev/null 2>&1 ; pwd -P )"
START_EPOCH=$1
MAIL_TO="$2"

if [[ -z $GOPATH ]];
then
    GOPATH=$HOME/go
fi


command="$GOPATH/bin/ktauditor --state_path="${KT_MONITOR_STATE_PATH}" --crtsh --crtsh_epoch_start=${START_EPOCH} --to=${MAIL_TO}" 

if [ -f "${SCRIPTPATH}/email-config.json" ]; then
    command+=" --mail_config=${SCRIPTPATH}/email-config.json"
fi

eval $command
