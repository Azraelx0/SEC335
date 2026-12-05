first i log back into dc with `impacket-smbexec -hashes :8d7d16aaca4ce189e04f3155e704fafe 'ws08.local/svc_backup@192.168.77.53'`
then run `powershell -Command "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4720,4728} -MaxEvents 20 | Format-List TimeCreated, Id, Message"` 
this gives id4728: (screenshot has cmd being run and that event)
<img width="1435" height="442" alt="image" src="https://github.com/user-attachments/assets/53344f0d-4678-4e42-9789-9af8c0e295f2" />

and id 4720
<img width="890" height="748" alt="image" src="https://github.com/user-attachments/assets/dcb12219-583a-410a-a400-a620d9824449" />
