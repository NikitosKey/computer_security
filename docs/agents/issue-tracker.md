# Трекер задач: GitHub

Задачи и спецификации этого репозитория живут в GitHub Issues. Все операции — через `gh`.

## Соглашения

- **Создать**: `gh issue create --title "..." --body "..."`. Многострочное тело — через heredoc.
- **Прочитать**: `gh issue view <номер> --json number,title,body,labels,comments`.
- **Список**: `gh issue list --state open --json number,title,body,labels,comments --jq '[.[] | {number, title, body, labels: [.labels[].name], comments: [.comments[].body]}]'` с фильтрами `--label` и `--state`.
- **Дочерняя задача**: `gh issue create --parent <родитель> ...` или `gh issue edit <родитель> --add-sub-issue <дочерняя>` (`gh` 2.94+). Без sub-issues — строка `Part of #<родитель>` в начале тела ребёнка.
- **Блокировки**: нативные зависимости GitHub: `gh issue create --blocked-by <n>,<n>` или `gh issue edit <ребёнок> --add-blocked-by <блокер>` (`gh` 2.94+). Иначе — строка `Blocked by: #<n>, #<n>` в начале тела. Задача разблокирована, когда все блокеры закрыты.
- **Счёт открытых блокеров**: `gh api repos/<owner>/<repo>/issues/<n> --jq .issue_dependencies_summary.blocked_by`.
- **Комментарий**: `gh issue comment <номер> --body "..."`.
- **Метки**: `gh issue edit <номер> --add-label "..."` / `--remove-label "..."`.
- **Закрыть**: сначала `gh issue comment`, затем `gh issue close <номер>`. На уже закрытом issue `gh issue close --comment` теряет комментарий и всё равно выходит с 0.

Репозиторий `gh` определяет сам внутри клона. Заводи задачи только в своём репозитории; перед первым `gh issue create` в сессии сверь цель через `gh repo view --json nameWithOwner`.

## PR как поверхность триажа

**PR как запросы: нет.** _(Поставь `yes`, если внешние PR считаются запросами на фичу; флаг читает `/triage`.)_

При значении `yes` PR проходят те же метки и состояния, что и issues, через `gh pr view --comments`, `gh pr diff`, `gh pr edit --add-label`, `gh pr close`. Нумерация issues и PR общая: `#42` проверяй через `gh pr view 42` и откатывайся к `gh issue view 42`.

## Когда навык говорит «опубликуй в трекере»

Создай GitHub issue.

## Когда навык говорит «получи нужную задачу»

Прочитай её способом **Прочитать** выше.

## Операции wayfinder

Карта — один issue с меткой `wayfinder:map`; дочерние тикеты — sub-issues с метками `wayfinder:<type>` (`research`/`prototype`/`grilling`/`task`). Взятие — `gh issue edit <n> --add-assignee @me`. Закрытие — комментарий с ответом, `gh issue close`, затем дополнение раздела Decisions-so-far в карте.
