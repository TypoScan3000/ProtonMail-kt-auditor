#!/bin/bash
KT_MONITOR_STATE_PATH=$HOME/.ktauditor
SCRIPTPATH="$( cd -- "$(dirname "$0")" >/dev/null 2>&1 ; pwd -P )"

MAIL_TO="$1"

if [[ -z $GOPATH ]];
then
    GOPATH=$HOME/go
fi

command="$GOPATH/bin/ktauditor --state_path=${KT_MONITOR_STATE_PATH} --mail_config=${SCRIPTPATH}/email-config.json --to=${MAIL_TO}  --live"

if [ -f "${SCRIPTPATH}/email-config.json" ]; then
    command+=" --mail_config=${SCRIPTPATH}/email-config.json"
fi

eval $command
