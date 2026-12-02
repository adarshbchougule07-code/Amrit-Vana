# Amrit & Vana Restaurant OS

A responsive restaurant management web-app prototype. The browser stores menu and cart settings locally; QR orders and guest service requests are saved by the local server and shared with staff screens.

## Run locally

Install the local QR generator and start the web app. The server requires Python 3:

```powershell
cd "C:\Users\Adarsh Chougule\Desktop\restaurant-management"
npm install
npm start
```

Open `http://localhost:8080` on the computer running the app. The server listens on the local network so phones on the same Wi-Fi can open it too.

## Included workflows

- Owner overview with sales, orders, occupancy, and service requests
- Separate customer, kitchen, and service staff pages
- Kitchen display by station with order status transitions; owners and kitchen staff can advance orders, while service staff cannot
- Interactive floor plan for seating, table service, and bill requests
- Unique scannable QR codes for each table, plus Kitchen and Service sign-in QR codes, with SVG downloads and print layouts
- QR links open the customer menu with the correct table preselected
- QR orders and table requests are stored on the server and appear on signed-in kitchen/service screens within a few seconds
- The uploaded ALLOPAZ flyer dishes and listed prices, grouped into menu categories
- Indian rupee (₹) pricing throughout the menu, order, and bill
- Separate owner sign-in and owner-only dashboard; customer QR menus stay public
- Server-checked sign-in for kitchen and service staff
- Owner-only reset of orders, receipts, requests, table activity, sales, and rewards, while keeping the menu, QR setup, and credentials
- Back buttons on the manager, customer, staff, and sign-in pages
- Menu search, category filters, availability controls, and adding dishes
- Customer menu for QR-style ordering, service requests, and a demo order receipt
- Simulated checkout with split bills, tips, cash/card/digital payment choices, and reviews
- A small menu quiz, rewards balance, and preparation-time estimate
- CSV export for a service summary

### Make table QR codes work on phones

For a quick test on the restaurant Wi-Fi:

1. Keep `npm start` running on the computer.
2. On that computer, run `ipconfig` and find the **IPv4 Address** under the active Wi-Fi adapter (for example, `192.168.1.25`).
3. Open the manager page on that computer, go to **QR codes**, and enter `http://<computer-ip>:8080` using your actual Wi-Fi IPv4 address. The QR codes update automatically. **Use page address** only if you opened the manager page with an address phones can reach.
4. Scan a newly generated table code with a phone connected to the same Wi-Fi. In the dashboard's **QR codes** section, the Kitchen and Service codes open their matching staff sign-in pages. If Windows Firewall prompts, allow Python on **Private networks**.

Do not print codes using `localhost` or `127.0.0.1`: those addresses point to the scanning phone itself. The app now warns and hides QR codes for those addresses. For guests on other networks, host the app at a public website and use that HTTPS address instead. The development server is for a trusted local network only; the owner dashboard is login-protected, but the development server is not intended for public production use.

### Deploy to Render

The repository includes a Render Blueprint and Dockerfile. For a persistent live service:

1. Create a **private** GitHub repository and upload this project. Do not add `.owner-auth.json`, `.staff-auth.json`, `.restaurant-operations.json`, or `.env`; these are excluded from Git and Docker builds.
2. In Render, create a new **Blueprint** from that private repository and review the service and persistent-disk costs before confirming. The included Blueprint uses a paid web service because Render persistent disks are not available on the free web-service plan.
3. Enter the four requested secret environment values in Render: `OWNER_USERNAME`, `OWNER_PASSWORD`, `STAFF_USERNAME`, and `STAFF_PASSWORD`. Use unique passwords of at least 12 characters. The same staff credentials are used for both the Kitchen and Service sign-in pages. Do not put credentials in this file or in Git.
4. Wait for the deploy and confirm the Render health check passes. The service uses Render's `PORT`, enables secure session cookies, and stores shared orders and requests under the persistent disk at `/var/data`.
5. Open the Render `onrender.com` address, sign in as owner, go to **QR codes**, and use that public HTTPS address to regenerate the table and staff QR codes before printing them.

The current local `.restaurant-operations.json` file is not uploaded; the hosted app starts with fresh operational data. A Render persistent disk is attached to one service instance, so this setup does not support horizontal scaling. Deploys can briefly interrupt service and require staff to sign in again. For a larger production deployment, move shared state to a managed database. Payments, Wi-Fi access, and rewards remain simulated.

Role pages: `customer.html?table=4`, `kitchen.html`, and `service.html`. The owner signs in at `owner-login.html`; after owner sign-in, choose **Team portals** to open each staff role. Opening the site root without a signed-in session opens owner sign-in; a signed-in owner or staff member is sent to their own page. Table QR links go directly to the public customer menu.

Use the staff credentials provided by the restaurant owner on the kitchen or service sign-in page. The owner and staff password verifiers are stored in the ignored `.owner-auth.json` and `.staff-auth.json` files and are never sent to the browser. Owner sessions last 25 hours, including after closing the mobile browser, and can be ended sooner with **Log out**; staff sessions expire after eight hours. Repeated incorrect sign-ins are temporarily rate-limited. The owner can reset operational activity from the dashboard by re-entering the owner password; connected customer pages clear open receipts and carts after detecting the reset. Menu edits and QR setup are preserved.

The owner, kitchen, and service pages are checked by the local server, and the server stores shared orders and service requests in the ignored `.restaurant-operations.json` file. Signed-in owner, kitchen, and service screens refresh shared operations automatically. Orders created before this server sync was added remain in their original browser and are not imported. Menu edits and QR setup remain browser-local. This demonstration uses plain HTTP and a simple password. Use it only on a trusted private network; public deployment requires HTTPS and a stronger password. Payments, Wi-Fi access, and rewards are simulated; there is no production POS, payment processor, or live restaurant integration.
