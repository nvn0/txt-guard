# txt-guard


Different antivirus, more like a decoy or a reverse trojan to detect which process is accessing the target file


---

```
go mod tidy
``` 

```
go build -o txt-guard .
```

Executar:

```
sudo ./txt-guard
```

Run in background (block mode recommended):

```
sudo nohup ./txt-guard &
```



---

In `config.json` use mode "interactive" or "block"
