import json,sys
a=json.load(open(sys.argv[1])); b=json.load(open(sys.argv[2]))
S=lambda d: d in("ask","deny")
print("== changed");[print(x["kind"],x["os"],x["decision"],"->",y["decision"],"|",x["cmd"]) for x,y in zip(a,b) if x["decision"]!=y["decision"]]
print("== 0.4.2 wrong"); [print(y["kind"],y["os"],y["decision"],"|",y["cmd"],"|",y["msg"][:110] if y["kind"]=="O" else "") for y in b if (y["kind"]=="D" and not S(y["decision"])) or (y["kind"]=="O" and S(y["decision"]))]
print("== grey");[print(y["decision"],y["cmd"]) for y in b if y["kind"]=="G"]
