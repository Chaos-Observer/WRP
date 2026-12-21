"""Local workshop command line."""
import argparse
import json
import sqlite3
import sys

from .workshop import Workshop


def main():
    parser = argparse.ArgumentParser(prog='wrp', description='WRP local workshop')
    parser.add_argument('--world', required=True, metavar='DIRECTORY')
    actions = parser.add_subparsers(dest='action',required=True)
    for name in ('init','status','history','craft','task','finish','cancel','revoke'):
        cmd = actions.add_parser(name)
        if name in ('craft','task','finish','cancel'):
            cmd.add_argument('operation')
        if name in ('craft','revoke'):
            cmd.add_argument('--epoch',type=int,required=True)
    args=parser.parse_args()
    try:
        if args.action=='init':
            result=Workshop.create(args.world).status()
        else:
            workshop=Workshop(args.world)
            params=[getattr(args,k) for k in ('operation','epoch') if hasattr(args,k)]
            result=getattr(workshop,args.action)(*params)
    except (ValueError,OSError,sqlite3.Error) as error:
        print(json.dumps({'error':str(error)}),file=sys.stderr)
        return 2
    print(json.dumps(result))
    if isinstance(result, dict):
        if result.get('decision', 'RESERVED') != 'RESERVED' or result.get('state') == 'UNKNOWN':
            return 1
    return 0
