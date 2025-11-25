<#
.SYNOPSIS
    Этот скрипт проверяет состояние DNS-серверов доменных контроллеров в Windows Domain, включая проверку 
    доступности форвардеров DNS, таких как условные форвардеры и Stub-зоны.

.DESCRIPTION
    Скрипт получает список доменных контроллеров, исключая контроллеры с режимом "Read-Only" (RODC), 
    проверяет их настройки DNS-сервисов, такие как условные форвардеры и Stub-зоны. Для каждого форвардера 
    проверяется доступность через порт TCP/53. Результаты экспортируются в файл в формате CSV или XLSX.

.PARAMETER ExportPath
    Путь, куда будет экспортирован отчет. Поддерживаются форматы CSV (разделитель "табуляция") и XLSX.

.PARAMETER LocalTest
    Выполнять тесты доступности форвардеров локально (по месту запуска скрипта).

.EXAMPLE
    .\Test-DNSConditionalForwarders.ps1 -ExportPath "C:\Reports\DNSHealthReport.xlsx"
    Этот пример выполняет скрипт и сохраняет отчет в формате XLSX по указанному пути.

.NOTES
Накорябал: Webuzel
Версия: 1.2
Дата: 2025-11-24
Изменен: 2025-11-24
#>

param (
    [Parameter(Mandatory = $false)]
    [string]$ExportPath = $MyInvocation.MyCommand.Name.Split('.')[0] + ".xlsx",

    [Parameter(Mandatory = $false)]
    [Alias("Local")]
    [switch]$LocalTest

)

# Импорт необходимых модулей
Import-Module DnsServer

# Вспомогательная функция проверки доступности порта сетевого узла (хоста)
function Test-Port {
    param (
        # Сетевое имя или адрес сетевого узла (хоста).
        [Parameter(Mandatory = $true)]
        [Alias("cn")]
        [string]$ComputerName,
        # Номер порта.
        [Parameter(Mandatory = $true)]
        [Alias("p")]
        [int]$Port,
        # Таймаут ожидания ответа (в милисекундах). По-умолчанию: 100 мсек.
        [Alias("t")]
        [int]$Timeout = 100 
    )
    # Вызов функции .Net для получения объекта соединения.
    $socket = New-Object System.Net.Sockets.TcpClient
    try {
        # Попытка установки соединения с конкретным адресом по конкретному порту
        $result = $socket.BeginConnect($ComputerName, $Port, $null, $null)
        # Получение результата соединения
        $success = $result.AsyncWaitHandle.WaitOne($Timeout, $true)
        if ($success) { # Если соединение успешно установлено
            $socket.EndConnect($result)
            return $true # вернуть положительный результат
        } else {
            return $false # иначе вернуть отрицательный результат.
        }
    } catch { # В случае любой ошибки установки соединения вернуть отрицательный результат.
        return $false
    } finally {
        # Корректное удаление объекта соединения.
        $socket.Dispose()
    }
}

# Проверка наличия в системе модуля ImportExcel

if ($ExportPath -and $ExportPath.ToLower().EndsWith(".xlsx")) {
    if (-not (Get-Module -ListAvailable -Name ImportExcel)) {
        Write-Host "[ИНФО] Модуль ImportExcel не найден. Установка: " -ForegroundColor Yellow -NoNewline
        try {
            Install-Module -Name ImportExcel -Force -Scope CurrentUser -ErrorAction Stop
            Write-Host "OK" -ForegroundColor Green
        } catch {
            Write-Host "Ошибка при установке модуля ImportExcel. Экспорт в XLSX невозможен." -ForegroundColor Red
            $ExportPath = $ExportPath -replace "\.xlsx$", ".csv"
            Write-Host "[ИНФО] Переключение на экспорт в CSV: $ExportPath" -ForegroundColor Yellow
        }
    }
}

# 1. Получаем имена всех доменных контроллеров (исключая RODC)
$domainControllers = Get-ADDomainController -Filter {IsReadOnly -eq $false} | Select-Object -ExpandProperty Name

#  Инициализация массива для хранения результатов
$result = @()

# 2. Обрабатываем каждый доменный контроллер
foreach ($dc in $domainControllers) {
    "Получение данных DNS для доменного контроллера $dc : " | Write-Host -NoNewline
    # Проверка соединения с портом TCP/53 очередного контроллера
    if (!(Test-Port -ComputerName $dc -Port 53)) {
        $result += [PSCustomObject]@{
            DomainController = $dc
            ZoneName         = "UNKNOWN"
            ZoneType         = "UNKNOWN"
            ForwarderIP      = "UNKNOWN"
            ConnectionStatus = "Ошибка подключения к DC"
        }
        "Ошибка подключения" | Write-Host -ForegroundColor Red
        continue # Перейти к следующему контроллеру
    }
    "OK" | Write-Host -ForegroundColor Green

    # Получаем все условные форвардеры и Stub-зоны
    "Получение зон: " | Write-Host -NoNewline
    $forwarders = Get-DnsServerZone -ComputerName $dc |
        Where-Object {($_.ZoneType -eq "Forwarder") -or ($_.ZoneType -eq "Stub")} |
        Select-Object ZoneName, ZoneType,@{n="ForwardersIPs";e={$_.MasterServers.IPAddressToString}}
    if ($forwarders) {"OK"|Write-Host -ForegroundColor Green}else{"Не удалось получить или зоны не настроены"|Write-Host -ForegroundColor Yellow}
    
    # 3. Проверяем доступность форвардеров
    foreach ($forwarder in $forwarders) {
        $forwardersIPs = $forwarder.ForwardersIPs
        "Обработка зоны $($forwarder.ZoneName)" | Write-Host
        foreach ($forwarderIP in $forwardersIPs) {
            "Проверка IP $($forwarderIP)`t : " | Write-Host -NoNewline
            if ($LocalTest) {
                $connectionTest = Test-Port -ComputerName $forwarderIP -Port 53
            } else {
                # Удаленное выполнение теста
                # Опция "Не создавать профиль пользователя на целевом компьютере" при создании новой сессии
                $sessionOption = New-PSSessionOption -NoMachineProfile
                $functionCode = "function Test-Port { ${function:Test-Port} }" #${function:Test-Port}
                $connectionTest = Invoke-Command -ComputerName $dc -SessionOption $sessionOption -ScriptBlock {
                    param ($functionCode,$forwarderIP)
                    #Invoke-Expression "function $($functionCode.Name) { $($functionCode.ScriptBlock) }"
                    . ([ScriptBlock]::Create($functionCode))
                    Test-Port -ComputerName $forwarderIP -Port 53
                } -ArgumentList $functionCode,$forwarderIP
            }

            $connectionStatus = if ($connectionTest) {"Успешно"} else {"Сбой"}
            $result += [PSCustomObject]@{
                DomainController = $dc
                ZoneName         = $forwarder.ZoneName
                ZoneType         = $forwarder.ZoneType
                ForwarderIP      = $forwarderIP
                ConnectionStatus = $connectionStatus
            }
            if ($connectionTest) {"$connectionStatus" | Write-Host -ForegroundColor Green} else { "$connectionStatus" | Write-Host -ForegroundColor Red}
        }
    }
}

# Экспорт результатов в CSV или XLSX
if ($ExportPath) {
    if ($ExportPath.ToLower().EndsWith(".xlsx") -and (Get-Module -ListAvailable -Name ImportExcel)) {
        $WorksheetName = (Get-ADDomain).DNSRoot
        $result | Export-Excel -Path $ExportPath -WorksheetName "$WorksheetName" -FreezeTopRow -AutoFilter -BoldTopRow -AutoSize
        Write-Host "[ИНФО] Данные экспортированы в XLSX: $ExportPath" -ForegroundColor Green
    } else {
        $result | Export-Csv -Path $ExportPath -NoTypeInformation -Encoding UTF8 -Delimiter "`t"
        Write-Host "[ИНФО] Данные экспортированы в CSV: $ExportPath" -ForegroundColor Green
    }
    Write-Host "Отчет создан и сохранен по пути:: $ExportPath"
} else {
    Write-Host "[ИНФО] Результаты:" -ForegroundColor Yellow
    $result | Format-Table -AutoSize
}

#END OF SCRIPT
