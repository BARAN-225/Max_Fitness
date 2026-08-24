# MAX FITNESS - MongoDB Fixed Version

## Project flow
Browser HTML -> FastAPI -> MongoDB Atlas

The HTML pages now use the same FastAPI origin (`API_BASE = ""`), so local and Render deployment do not depend on a hard-coded API hostname.

## MongoDB collections
- users
- otps
- profiles
- payments
- products

## Setup
1. Copy `.env.example` to `.env`.
2. Put your MongoDB Atlas connection string in `MONGO_URI`.
3. In MongoDB Atlas Network Access, allow the server's IP / deployment environment as appropriate.
4. Install: `pip install -r requirements.txt`
5. Run: `python -m uvicorn main:app --reload --host 0.0.0.0 --port 8000`
6. Open `http://localhost:8000/`
7. Check `http://localhost:8000/health`.

Do not commit `.env` to GitHub.


## Payment verification changes

- Normal users sign in and are redirected to `users_catalog.html`.
- `users_catalog.html` displays only product image, name and price.
- Product image paths are resolved against the FastAPI server, preventing broken relative-image URLs.
- New `payment_status` and `payment_expires_at` fields are stored in `users`.
- Admin reviews submitted payment screenshots in `admin_verification.html`.
- Admin verification marks the payment and user as `paid` for 30 days.
- A background worker automatically changes expired paid memberships to `unpaid`.
- The member dashboard refreshes payment status and shows a green Paid box or red Unpaid box.
- Product creation/update is protected by the admin credentials sent by the admin UI.


## Requested UI and catalog updates

- Login, registration and admin pages include JavaScript show/hide password eye toggles.
- Member dashboard checks full name, phone number and profile photo and displays `Completed` only when all three are present.
- Admin product dashboard supports add, edit/update and delete operations for catalog products.
- Product deletion requires confirmation and is protected by the admin credentials.


## Payment status source of truth

- `GET /api/payment-status/{username}` reads the latest payment directly from the `payments` collection.
- A member is shown as `paid` only when that payment is admin-verified and its `expires_at` is still in the future.
- The dashboard no longer uses the `users.payment_status` field as the source of truth for displaying verification.

## Profile completion source of truth

- Profile information is saved in the `profiles` collection.
- The dashboard displays `Completed` only after the saved profile contains full name, phone number, profile photo, and `profile_status: completed`.
