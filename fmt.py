csv = []
with open("out.csv", "r") as f:
    lines = f.readlines()
    for i in range(len(lines)):
        if i==0:
            print(lines[i], end="")
            continue
        csv.append([int(j) for j in lines[i].strip().split(",")])
out=[]
for i in csv:
    out.append([i[0], i[2]-i[1], i[3]-i[2]])
for i in out:
    for j in i:
        print(j, end=",")
    print()
