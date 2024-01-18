SCRIPTPATH="$( cd -- "$(dirname "$0")" >/dev/null 2>&1 ; pwd -P )"
CERTSPOTTER_VERSION=v0.18.0

go install software.sslmate.com/src/certspotter/cmd/certspotter@${CERTSPOTTER_VERSION}
go install $SCRIPTPATH/../cmd/ktauditor/ktauditor.go
