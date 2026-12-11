# FixMate - Professional Home Services Platform

FixMate is a full-stack home services marketplace application built with React, Vite, Tailwind CSS, Express, and an embedded persistent JSON database.

---

## 🚀 How to Run in Visual Studio Code (VS Code)

### Step 1: Extract the ZIP
1. Extract the downloaded `fixmate-vscode.zip` file to a folder of your choice on your computer.
2. Open **Visual Studio Code**.
3. In VS Code, go to **File > Open Folder...** and select the extracted folder.

---

### Step 2: Open Integrated Terminal
- Press ``Ctrl + ` `` (Windows / Linux) or ``Cmd + ` `` (Mac) to open the VS Code terminal.

---

### Step 3: Install Dependencies
Make sure you have **Node.js 20.19+ or 22.12+** installed on your system ([Download Node.js](https://nodejs.org/)). Vite 8 requires one of these supported Node.js versions.
In the VS Code terminal, run:

```bash
npm install
```

---

### Step 4: Start the Development Server
Run the following command in the terminal:

```bash
npm run dev
```

You will see:
```text
  ➜  Local:   http://localhost:3000/
  ➜  Network: http://0.0.0.0:3000/
  FixMate Server ready in development mode on port 3000
```

---

### Step 5: Open in Your Browser
Open your browser and navigate to:
👉 **`http://localhost:3000`**

---

## 🔑 Pre-Configured Test Logins

All accounts and passwords are stored in `data/fixmate_db.json` and work permanently from any browser or device:

| Role | Name | Email | Password |
|---|---|---|---|
| **Service Partner** | Mahak Dapkara | `mahakdapkara@gmail.com` | `Partner@2025` |
| **Service Partner** | Mahak (Alias) | `mahak@gmail.com` | `Partner@2025` |
| **Service Partner** | Rajesh Kumar (Electrician) | `rajesh.electrician@fixmate.com` | `Rajesh@Elec1` |
| **Customer** | Rahul (Registered) | `dedeepya648@gmail.com` | `Customer@123` |
| **Customer** | Rahul Sharma | `customer@fixmate.com` | `Customer@123` |
| **Administrator** | Priya Mehta | `admin@fixmate.com` | `Admin@FixMate2026` |

*Note: You can also register brand new customer or partner accounts directly on the sign-in modal, or use "Forgot password?" to reset anytime with a 6-digit verification code.*

---

## 🛠 Available Scripts

- `npm run dev` - Starts the full-stack Express server with Vite middleware on port 3000.
- `npm run build` - Builds the frontend application for production into `dist/`.
- `npm run lint` - Runs TypeScript checks across the entire codebase (`tsc --noEmit`).
- `npm run start` - Runs the backend server in production mode.
