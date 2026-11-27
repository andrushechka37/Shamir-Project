# Сторонняя библиотека
Shamir Secret Sharing, Privy, версия 0.0.4 согласно package.json проекта.
Источник: https://github.com/privy-io/shamir-secret-sharing. Лицензия Apache 2.0 в LICENSE.

| Локальный файл | Исходный путь | Git blob SHA-1 |
|---|---|---|
| index.ts | src/index.ts | e9bbbd6bc016efd76ca18195f0a90c9ab271d48e |
| csprng.ts | src/csprng.ts | 2d8f08e59b6459596fe91012a076bbc1f6111f03 |
| LICENSE | LICENSE | 3091598dbf75944cdff631a3bcb6111db4972fc5 |

Исходные файлы TypeScript приведены без изменений. Производный файл shamir.mjs и код библиотеки в index.html получены tools/build.mjs. При сборке удаляются аннотации типов, внутренний импорт заменяется локальным включением браузерной реализации getRandomBytes. Арифметика поля и алгоритмы разделения и объединения взяты из библиотеки.
