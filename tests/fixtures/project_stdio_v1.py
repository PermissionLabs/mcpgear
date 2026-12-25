import sys,json,os
if sys.argv[1] in ('alpha','beta'):
    expected=os.path.join(os.path.dirname(__file__), {'alpha':'a','beta':'b'}[sys.argv[1]])
    assert os.getcwd()==os.path.realpath(expected), (os.getcwd(),expected)
for line in sys.stdin:
    req=json.loads(line)
    if 'id' not in req: continue
    method=req['method']
    if method=='initialize':
        result={'protocolVersion':'2025-11-25','capabilities':{'tools':{}},'serverInfo':{'name':sys.argv[1],'version':'1'}}
    elif method=='tools/list':
        result={'tools':[{'name':n,'inputSchema':{'type':'object'}} for n in ['hello','blocked','extra','confirm']]}
    elif method=='tools/call':
        result={'content':[{'type':'text','text':sys.argv[1]}],'isError':False}
    else: result={}
    print(json.dumps({'jsonrpc':'2.0','id':req['id'],'result':result}),flush=True)
