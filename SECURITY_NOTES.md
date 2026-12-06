\# Security exposure baseline



Date: 2026-12-06



\- GET /recipes → 200 OK, returns full list of recipes to an anonymous requester.



\- PATCH /recipes/1 → 200 OK, lets an anonymous requester change the title of an existing recipe.


\- DELETE /recipes/1 → 204 No Content, lets an anonymous requester permanently delete an existing recipe.

