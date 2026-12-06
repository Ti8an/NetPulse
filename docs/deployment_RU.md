# Развёртывание NetPulse на Windows и Linux

[English](deployment.md) · [README на русском](../README_RU.md)

В примере Linux-сервер ведёт захват, Windows-клиент проверяет соединения напрямую и через VPN, затем на Windows формируется единый отчёт. Используйте сервер и сеть, на диагностику которых у вас есть разрешение. Windows нужен **адрес сервера**, а Linux-захвату нужен **адрес клиента, видимый серверу**. Из-за NAT и VPN этот адрес может отличаться для каждого маршрута.

## 1. Подготовьте обе машины

Скопируйте полное дерево проекта на обе машины. В примере Windows-копия находится в `C:\Tools\NetPulse`, Linux-копия в `~/NetPulse`. Используйте приватные каталоги с правом записи.

Для Windows нужны Python 3.11+ в PATH и Windows PowerShell 5.1. На Linux нужны Python 3.11+, Bash, tcpdump и GNU timeout. Для фонового запуска нужны systemd и права sudo для захвата. На Linux проверьте установленные команды:

```bash
cd ~/NetPulse
python3 --version
command -v bash tcpdump timeout systemd-run
python3 core/netpulse/config.py --config config/config.example.json
bash linux.sh --help
```

Проверьте синхронизацию часов. Пример использует TCP-порты 443 и 8443. Если нужны другие порты, укажите одинаковый список на обеих машинах. NetPulse обращается к существующим службам. Отказ в подключении тоже является результатом диагностики.

## 2. Запустите захват на Linux

Уточните по журналам своего сервера или сети, какие адреса сервер видит для DIRECT и VPN. Внешний сервис GeoIP может видеть другой адрес. Запустите два временных юнита до отключения SSH:

```bash
cd ~/NetPulse
repo=$(pwd -P)
mkdir -p "$repo/results"
read -r -p 'IP клиента, видимый серверу для DIRECT: ' direct_ip
read -r -p 'IP клиента, видимый серверу для VPN: ' vpn_ip

for mode in direct vpn; do
    peer=$direct_ip
    if [[ $mode == vpn ]]; then peer=$vpn_ip; fi
    sudo systemd-run --unit="netpulse-$mode" \
      --property=RuntimeMaxSec=16min --property=TimeoutStopSec=10s \
      --setenv="NETPULSE_OUT=$repo/results/$mode-server" \
      --working-directory="$repo" /usr/bin/bash "$repo/linux.sh" capture "$peer" 900 443,8443
done
```

Скрипт создаёт каталоги `results/direct-server` и `results/vpn-server`. Для повторного запуска используйте новые имена каталогов и юнитов либо сначала перенесите завершённые сессии в приватный архив. Оба окна захвата длятся 15 минут. Перед отключением SSH проверьте готовность:

```bash
sudo systemctl status netpulse-direct.service netpulse-vpn.service
sudo grep -H 'listening on' results/direct-server/capture-stderr.txt results/vpn-server/capture-stderr.txt
```

В обоих файлах stderr должна появиться строка `listening on`. Для пробного запуска в текущей SSH-сессии можно скопировать `config/config.example.json` в `config/config.json`, вписать один проверенный адрес в массив `server.allowed_clients` и запустить `sudo bash linux.sh capture`. В этом режиме длительность, список портов и ограничения захвата читаются из JSON. В примере с двумя юнитами адреса, длительность и порты передаются явно, а ограничения захвата берутся из значений по умолчанию.

## 3. Выполните DIRECT- и VPN-проверки на Windows

Закройте управляющую SSH-сессию и отключите VPN. В Windows PowerShell запустите диагностику и выберите нужный исходный интерфейс:

```powershell
cd 'C:\Tools\NetPulse'
python --version
python .\core\netpulse\config.py --config .\config\config.example.json

$server = Read-Host 'Разрешённый IP-адрес или имя сервера'
.\start.bat -Target "$server" -Ports "443,8443" -TimeoutMs 2500 -Attempts 3 -IntervalSeconds 2 -Mode DIRECT
```

Включите VPN, выберите VPN-интерфейс и повторите проверку с тем же сервером и портами:

```powershell
.\start.bat -Target "$server" -Ports "443,8443" -TimeoutMs 2500 -Attempts 3 -IntervalSeconds 2 -Mode VPN
```

Запишите два пути к каталогам сессий, которые выведет клиент. В каждом есть `probes.csv`. Если параметры нужно использовать регулярно, скопируйте `config/config.example.json` в `config/config.json`, задайте `network.target` и порты, проверьте командой `python .\core\netpulse\config.py`, затем запустите `.\start.bat -Mode DIRECT`.

## 4. Получите результаты захвата

После завершения захвата вернитесь на Linux по разрешённому каналу администрирования. При штатном завершении в `capture-exit.txt` будет `0` или `124`. Проверьте stderr на потери пакетов и ошибки:

```bash
cd ~/NetPulse
repo=$(pwd -P)
sudo journalctl -u netpulse-direct.service -u netpulse-vpn.service -n 40 --no-pager
sudo cat results/{direct,vpn}-server/capture-exit.txt
sudo tail -n 5 results/{direct,vpn}-server/capture-stderr.txt
```

Для досрочной остановки только этих юнитов выполните `sudo systemctl stop netpulse-direct.service netpulse-vpn.service`. После досрочной остановки полнота захвата может остаться непроверенной.

Создайте архив, доступный вашему SSH-пользователю. Права исходных каталогов захвата сохранятся:

```bash
umask 077
export_dir=$(mktemp -d)
sudo tar -czf - -C "$repo/results" direct-server vpn-server > "$export_dir/netpulse-captures.tar.gz"
printf '%s\n' "$export_dir/netpulse-captures.tar.gz"
```

На Windows откройте PowerShell из каталога NetPulse и укажите SSH-адрес и путь к архиву, выведенный предыдущей командой:

```powershell
New-Item -ItemType Directory -Force .\results\import | Out-Null
$sshHost = Read-Host 'Адрес SSH в виде user@host или псевдоним'
$remoteArchive = Read-Host 'Путь к архиву, выведенный сервером'
scp "${sshHost}:$remoteArchive" .\results\import\
tar -xzf .\results\import\netpulse-captures.tar.gz -C .\results\import
```

## 5. Соберите отчёт на Windows

```powershell
$directCsv = Read-Host 'Полный путь к DIRECT probes.csv'
$vpnCsv = Read-Host 'Полный путь к VPN probes.csv'
$directIp = Read-Host 'IP клиента, видимый серверу для DIRECT'
$vpnIp = Read-Host 'IP клиента, видимый серверу для VPN'

python .\compare.py "$directCsv" .\results\import\direct-server --source-ip "$directIp" --vpn "$vpnCsv" --vpn-capture .\results\import\vpn-server --vpn-source-ip "$vpnIp" -o .\results\comparison\combined.csv
if ($LASTEXITCODE -eq 0) { Invoke-Item .\results\comparison\combined.html }
```

В `results\comparison` появятся `combined.html`, `combined.json` и `combined.csv`. Если серверный захват недоступен, соберите отчёт только по клиентским данным: `python .\compare.py "$directCsv" --vpn "$vpnCsv" -o .\results\comparison\combined.csv`.

Если пакеты не сопоставились, проверьте адрес клиента со стороны сервера, интерфейс, порты, время UTC и счётчики потерь. Тайм-аут и различия DIRECT/VPN могут иметь несколько причин. Храните захваты и отчёты локально и проверяйте их перед передачей.
