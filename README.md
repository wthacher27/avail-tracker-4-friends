# Availability Tracker

Everyone in a group marks the days and hours they're free, so you can see when people can actually hang out.

**Live site: https://avail-tracker-4-friends.vercel.app**

## How it works

- Enter a name and join a group. You don't need a password to join, but you need to set one to create a group.
- Tap a day to set the hours you're free. Each week is saved separately, and you can copy the previous week.
- The group page shows everyone's hours for the week and how many people are available each day.
- **Share link** gives you a link that opens the group directly.
- Groups can be private, which hides them from non-members and asks for a passcode to join.

## Code

| File | What it does |
|---|---|
| `index.html` | The whole front end, in plain JavaScript with Tailwind from a CDN. |
| `api/availability.js` | One Vercel serverless function that handles every request and stores data in Upstash Redis through its REST API. It has no npm dependencies. |

Passwords are salted and hashed with scrypt. Dates more than five weeks old are dropped the next time someone saves.

## Run your own

1. Import the repo into Vercel.
2. Add an Upstash Redis store to the project, which sets `KV_REST_API_URL` and `KV_REST_API_TOKEN`.
3. Redeploy.

To run it locally, use `vercel env pull .env.local` and then `vercel dev`. This uses the same database as the
environment you pulled from.
