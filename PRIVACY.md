# Privacy

NetPulse keeps diagnostics on the machines that run it. Client sessions can contain probe destinations, source addresses, interface names, timings, connection outcomes and read-only inventory. The optional GeoIP lookup sends an HTTPS request to the documented provider. The provider sees the source address of that connection.

Linux text capture records filtered packet metadata for an explicit peer and port list. Binary PCAP requires separate authorization and may contain application bytes within the capture snapshot. The UDP responder processes messages in memory and logs startup and counts.

Use a restricted output directory. Review data before copying it off the host. A private report can include inventories, addresses and diagnostic text. To share a reduced report, use `compare.py --sanitized` with a separate output basename. This mode omits inventories and arbitrary metadata, replaces IP addresses with per-export labels, and normalizes timestamps to a relative timeline. Port numbers, connection outcomes and timing patterns remain visible and may still identify a session to someone with other information. Share only the intended export files, after review.

## Конфиденциальность

NetPulse хранит диагностику локально. Клиентские сессии могут содержать адреса, имена интерфейсов, время, результаты подключений и сетевую инвентаризацию. GeoIP включается отдельно. При включении поставщик видит адрес HTTPS-соединения.

Текстовый Linux-захват сохраняет метаданные отфильтрованного трафика для указанного клиента и списка портов. Бинарный PCAP требует отдельного согласия и может содержать прикладные данные.

Для передачи используйте `compare.py --sanitized` с отдельным именем файла. Режим исключает инвентаризацию и произвольный текст, заменяет IP локальными псевдонимами и нормализует время. Порты и временные закономерности сохраняются и могут позволить узнать сеанс при наличии других сведений. Перед отправкой проверьте все экспортированные файлы.
