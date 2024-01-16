#!/bin/bash
if [[ -z $GOPATH ]];
then
    GOPATH=$HOME/go
fi

$GOPATH/bin/ktauditor --client --origin="certspotter" --certificate_path=${CERT_FILENAME}
