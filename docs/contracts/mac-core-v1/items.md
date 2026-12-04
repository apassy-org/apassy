# Item operations

| Operation | Request fields | Result |
| --- | --- | --- |
| `items` | `{"query":"","kind":null}`. A non-null kind is `api_key`, `login`, `ssh_key`, `database`, or `custom`. | `{"items":[{"id":12,"name":"Stripe test","kind":"api_key","service":"api.stripe.com","project":"","revision":3}]}` |
| `items` folder filter | Add `"folder":"f1"` to the request to include only credentials in that folder or its subfolders. Omit the field or pass null for all folders. | Same shape as `items`. |
| `item` | `{"id":12}` | `{"id":12,"name":"…","kind":"api_key","service":"…","project":"…","notes":"…","username":"","website":"","host":"api.stripe.com","revision":3,"archived":false,"secret_fields":[{"name":"secret","label":"Secret"}],"details":[{"name":"var","label":"Variable","value":"STRIPE_SECRET_KEY","hidden":false,"totp":false}]}`. Secret fields have only a name and a label. Hidden details have `value:null`. |
