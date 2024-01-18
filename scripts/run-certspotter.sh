#!/bin/bash
SCRIPTPATH="$( cd -- "$(dirname "$0")" >/dev/null 2>&1 ; pwd -P )"

KT_MONITOR_STATE_PATH=$HOME/.ktauditor
if [[ -z $GOPATH ]]; then
    GOPATH=$HOME/go
fi
CERTSPOTTER_STATE_PATH=${KT_MONITOR_STATE_PATH}/certspotter

mkdir -p $CERTSPOTTER_STATE_PATH

command="$GOPATH/bin/certspotter -start_at_end -state_dir ${CERTSPOTTER_STATE_PATH} -script ${SCRIPTPATH}/hook-certspotter-ktauditor.sh -watchlist ${SCRIPTPATH}/watchlist -verbose"

if [ -f "${SCRIPTPATH}/logs.json" ]; then
    command+=" -logs ${SCRIPTPATH}/logs.json"
fi

eval $command
