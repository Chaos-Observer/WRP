"""Temporary local browser fixture only. Never print generated secrets."""
import json
from hashlib import sha256
import os
from pathlib import Path
import socket
import sys
from create_browser_node_fixture import create_identity


def main():
    root = Path(sys.argv[1]).resolve(strict=True)
    if len(sys.argv) == 4 and sys.argv[2] in ('--replica-group','--social-group','--alpine-group','--asset-group','--account-group','--account-assets-group'):
        endpoints = json.loads(sys.argv[3])
        if not isinstance(endpoints,list) or len(endpoints) != 3 or sorted(e.get('id') for e in endpoints) != [1,2,3]:
            raise SystemExit('expected exactly three fixture voters')
        for endpoint in endpoints:
            address, policy = endpoint.get('address'), endpoint.get('policy')
            if not isinstance(address,str) or not address.startswith('[::1]:') or not address.rsplit(':',1)[1].isdigit():
                raise SystemExit('expected fixture IPv6 loopback path')
            if not isinstance(policy,list) or len(policy) != 32 or any(type(b) is not int or not 0 <= b <= 255 for b in policy):
                raise SystemExit('expected fixture authorization policy')
        if len({tuple(e['policy']) for e in endpoints}) != 1:
            raise SystemExit('fixture authorization policies differ')
        for name in ('one','two'):
            path = root / (name + '.json')
            config = json.loads(path.read_text(encoding='utf-8'))
            primary = next((e for e in endpoints if config['server_address'] == e['address'] and config['server_certificate'] == f"voter-{e['id']}.cert.der"), None)
            if primary is None:
                raise SystemExit('fixture primary is not enrolled')
            config['replica_group'] = {'enrollment_policy': primary['policy'], 'alternates':[
                {'server_address': e['address'], 'server_name':'localhost', 'server_certificate':f"voter-{e['id']}.cert.der"}
                for e in endpoints if e['id'] != primary['id']]}
            if sys.argv[2] == '--asset-group':
                config['replica_group']['host_profile'] = 'assets-raft-host/1'
            if sys.argv[2] in ('--account-group', '--account-assets-group'):
                inventory = sys.argv[2] == '--account-assets-group'
                config['replica_group']['host_profile'] = ('account-assets-raft-host/1' if inventory
                                                           else 'account-pelagos-raft-host/1')
                roles = ('controller', 'guardian', 'reader') if inventory else ('controller', 'guardian')
                for role in roles:
                    principal = name + '-' + role
                    private = dict(config, certificate=principal+'.cert.der', private_key=principal+'.key.der')
                    private_path = root / (principal + '.json')
                    private_path.write_text(json.dumps(private), encoding='utf-8')
                    os.chmod(private_path, 0o600)
            if sys.argv[2] == '--alpine-group':
                config['replica_group']['host_profile'] = 'alpine-raft-host/1'
            if sys.argv[2] == '--social-group':
                config['replica_group']['host_profile'] = 'social-raft-host/1'
            path.write_text(json.dumps(config),encoding='utf-8')
            os.chmod(path,0o600)
            if sys.argv[2] in ('--asset-group','--account-group','--account-assets-group') and name == 'two':
                for endpoint in endpoints:
                    direct = dict(config, server_address=endpoint['address'],
                                  server_certificate=f"voter-{endpoint['id']}.cert.der",
                                  replica_group=dict(config['replica_group'], alternates=[]))
                    direct_path = root / f"two-direct-{endpoint['id']}.json"
                    direct_path.write_text(json.dumps(direct), encoding='utf-8')
                    os.chmod(direct_path, 0o600)
        return
    if len(sys.argv) == 4:
        address, member = sys.argv[2:]
        if not address.startswith('[::1]:') or not address.rsplit(':',1)[1].isdigit() or member not in ('1','2','3'):
            raise SystemExit('expected local fixture member address')
        for actor, name in enumerate(('one','two'),1):
            c={'actor':[actor]*32,'bind':'[::1]:0','server_address':address,'server_name':'localhost','world':[5]*32,
               'certificate':name+'.cert.der','private_key':name+'.key.der','server_certificate':f'voter-{member}.cert.der'}
            (root/(name+'.json')).write_text(json.dumps(c),encoding='utf-8')
        return
    social = sys.argv[2:] == ['--social']
    alpine = sys.argv[2:] == ['--alpine']
    assets = sys.argv[2:] == ['--assets']
    inventory = sys.argv[2:] == ['--account-assets']
    account = inventory or sys.argv[2:] == ['--account']
    if (len(sys.argv)!=2 and not account and not social and not alpine and not assets) or any(root.iterdir()):
        raise SystemExit('expected fresh empty temporary directory')
    for name in ('voter-1','voter-2','voter-3','one','two'):
        create_identity(root,name)
    if account:
        roles = ('controller', 'guardian', 'reader') if inventory else ('controller', 'guardian')
        for name in ('one', 'two'):
            for role in roles:
                create_identity(root, name + '-' + role)
        def pin(name):
            return list(sha256((root / (name+'.cert.der')).read_bytes()).digest())
    sockets=[]
    try:
        for _ in range(3):
            s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM)
            s.bind(('::1',0));sockets.append(s)
        members=[{'id':i,'certificate':f'voter-{i}.cert.der','address':f'[::1]:{s.getsockname()[1]}','server_name':'localhost'} for i,s in enumerate(sockets,1)]
        for i in range(1,4):
            c={'member':i,('domain' if social else 'world'):[5]*32,'replica_bind':members[i-1]['address'],'client_bind':'[::1]:0','database':f'voter-{i}.sqlite',
               'certificate':f'voter-{i}.cert.der','private_key':f'voter-{i}.key.der','members':members,
               'clients':[{'certificate':name+'.cert.der','actor':[actor]*32} for actor,name in enumerate(('one','two'),1)]}
            if account:
                c['host_profile']='account-pelagos-raft-host/1'
                accounts=[]
                for actor, name in enumerate(('one','two'),1):
                    for role in roles:
                        c['clients'].append({'certificate':name+'-'+role+'.cert.der','actor':[actor]*32})
                    accounts.append({'account':[actor]*32,'controller':pin(name+'-controller'),
                                     'recovery':{'threshold':1,'members':[pin(name+'-guardian')]}})
                if inventory:
                    c['host_profile'] = 'account-assets-raft-host/1'
                    c['account_assets_genesis'] = {'accounts': accounts, 'issuers': [[1]*32]}
                else:
                    c['account_genesis']={'seed':42,'accounts':accounts}
            if assets:
                c['host_profile'] = 'assets-raft-host/1'
                c['asset_issuers'] = [[1]*32]
            if alpine:
                c['host_profile'] = 'alpine-raft-host/1'
            path=root/f'voter-{i}.json';path.write_text(json.dumps(c),encoding='utf-8');os.chmod(path,0o600)
    finally:
        for s in sockets:s.close()


if __name__=='__main__':
    main()
