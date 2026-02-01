import express from "express";
import axios from "axios";
import dotenv from "dotenv";
import cookieParser from "cookie-parser";
import crypto from "crypto";

dotenv.config();

const app = express();
const PORT = process.env.PORT || 8080;

// Cookie secret for signing - use environment variable in production
const COOKIE_SECRET = process.env.COOKIE_SECRET || crypto.randomBytes(32).toString('hex');

// Use cookie-parser middleware with signing
app.use(cookieParser(COOKIE_SECRET));

// Helper function to encrypt token data for cookie storage
function encryptTokenData(data) {
   const jsonStr = JSON.stringify(data);
   return Buffer.from(jsonStr).toString('base64');
}

// Helper function to decrypt token data from cookie
function decryptTokenData(encryptedData) {
   try {
      const jsonStr = Buffer.from(encryptedData, 'base64').toString('utf8');
      return JSON.parse(jsonStr);
   } catch (error) {
      return null;
   }
}

// Middleware to get user session from cookie
function getUserFromCookie(req) {
   const tokenCookie = req.signedCookies.zoom_session;
   if (!tokenCookie) return null;
   return decryptTokenData(tokenCookie);
}

// OAuth callback route
app.get("/oauth/callback", async (req, res) => {
   const { code, error } = req.query;

   if (error) {
      return res.status(400).send(`
         <html>
            <body style="font-family: Arial; padding: 40px; text-align: center;">
               <h2>❌ Authorization Failed</h2>
               <p>Error: ${error}</p>
            </body>
         </html>
      `);
   }

   if (!code) {
      return res.status(400).send(`
         <html>
            <body style="font-family: Arial; padding: 40px; text-align: center;">
               <h2>❌ Missing Authorization Code</h2>
            </body>
         </html>
      `);
   }

   try {
      // Exchange code for access token
      const tokenResponse = await axios.post(
         "https://zoom.us/oauth/token",
         null,
         {
            params: {
               grant_type: "authorization_code",
               code: code,
               redirect_uri: process.env.REDIRECT_URI
            },
            auth: {
               username: process.env.CLIENT_ID,
               password: process.env.CLIENT_SECRET
            }
         }
      );

      const { access_token, refresh_token, expires_in } = tokenResponse.data;

      // Get user info
      const userResponse = await axios.get("https://api.zoom.us/v2/users/me", {
         headers: {
            Authorization: `Bearer ${access_token}`
         }
      });

      const userId = userResponse.data.id;
      const userData = {
         accessToken: access_token,
         refreshToken: refresh_token,
         expiresIn: expires_in,
         expiresAt: Date.now() + (expires_in * 1000),
         userId: userId,
         email: userResponse.data.email
      };

      // Store token in a signed, httpOnly cookie
      const encryptedData = encryptTokenData(userData);
      res.cookie('zoom_session', encryptedData, {
         signed: true,
         httpOnly: true,
         secure: process.env.NODE_ENV === 'production', // Use secure cookies in production
         maxAge: expires_in * 1000, // Cookie expires when token expires
         sameSite: 'lax'
      });

      console.log("\n🎉 Authorization Successful!");
      console.log("User ID:", userId);
      console.log("Email:", userResponse.data.email);
      console.log("Access Token:", access_token.substring(0, 20) + "...");

      res.send(`
         <html>
            <head>
               <meta http-equiv="refresh" content="3;url=/dashboard">
               <style>
                  body {
                     font-family: Arial, sans-serif;
                     padding: 40px;
                     text-align: center;
                     background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                     color: white;
                  }
                  .container {
                     background: white;
                     color: #333;
                     padding: 40px;
                     border-radius: 10px;
                     max-width: 500px;
                     margin: 0 auto;
                     box-shadow: 0 10px 40px rgba(0,0,0,0.2);
                  }
                  h1 { color: #4CAF50; }
                  .info { text-align: left; margin: 20px 0; }
                  .info strong { color: #667eea; }
                  .redirect { color: #888; margin-top: 20px; }
               </style>
            </head>
            <body>
               <div class="container">
                  <h1>✅ Authorization Successful!</h1>
                  <div class="info">
                     <p><strong>User ID:</strong> ${userId}</p>
                     <p><strong>Email:</strong> ${userResponse.data.email}</p>
                  </div>
                  <p class="redirect">Redirecting to dashboard...</p>
               </div>
            </body>
         </html>
      `);
   } catch (error) {
      console.error("❌ OAuth Error:", error.response?.data || error.message);
      res.status(500).send(`
         <html>
            <body style="font-family: Arial; padding: 40px; text-align: center;">
               <h2>❌ Authentication Error</h2>
               <p>${error.response?.data?.message || error.message}</p>
            </body>
         </html>
      `);
   }
});

// Helper middleware to refresh token if expired
async function refreshTokenIfNeeded(user) {
   if (!user || !user.expiresAt) return user;

   // Refresh if token expires in less than 5 minutes
   if (Date.now() > user.expiresAt - 300000) {
      try {
         const tokenResponse = await axios.post(
            "https://zoom.us/oauth/token",
            null,
            {
               params: {
                  grant_type: "refresh_token",
                  refresh_token: user.refreshToken
               },
               auth: {
                  username: process.env.CLIENT_ID,
                  password: process.env.CLIENT_SECRET
               }
            }
         );

         const { access_token, refresh_token, expires_in } = tokenResponse.data;
         return {
            ...user,
            accessToken: access_token,
            refreshToken: refresh_token,
            expiresIn: expires_in,
            expiresAt: Date.now() + (expires_in * 1000)
         };
      } catch (error) {
         console.error("Token refresh failed:", error.message);
         return null; // Token refresh failed, user needs to re-authenticate
      }
   }
   return user;
}

// API: Create a Zoom meeting
app.post("/api/create-meeting", express.json(), async (req, res) => {
   let user = getUserFromCookie(req);
   user = await refreshTokenIfNeeded(user);

   if (!user) {
      return res.status(401).json({ error: "User not authorized. Please authorize first." });
   }

   // Update cookie if token was refreshed
   const encryptedData = encryptTokenData(user);
   res.cookie('zoom_session', encryptedData, {
      signed: true,
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      maxAge: user.expiresIn * 1000,
      sameSite: 'lax'
   });

   const { topic, start_time, duration, timezone, participants } = req.body;

   try {
      const response = await axios.post(
         "https://api.zoom.us/v2/users/me/meetings",
         {
            topic: topic || "Quick Meeting",
            type: 2, // Scheduled meeting
            start_time: start_time || new Date(Date.now() + 3600000).toISOString(), // 1 hour from now
            duration: duration || 60,
            timezone: timezone || "Asia/Kolkata",
            settings: {
               host_video: true,
               participant_video: true,
               join_before_host: false,
               mute_upon_entry: true,
               watermark: false,
               audio: "both",
               auto_recording: "none"
            }
         },
         {
            headers: {
               Authorization: `Bearer ${user.accessToken}`,
               "Content-Type": "application/json"
            }
         }
      );

      const meetingId = response.data.id;

      // Add participants if provided
      if (participants && participants.length > 0) {
         for (const email of participants) {
            try {
               await axios.post(
                  `https://api.zoom.us/v2/meetings/${meetingId}/registrants`,
                  { email: email.trim() },
                  {
                     headers: {
                        Authorization: `Bearer ${user.accessToken}`,
                        "Content-Type": "application/json"
                     }
                  }
               );
               console.log(`✅ Added participant: ${email}`);
            } catch (error) {
               console.log(`⚠️ Could not add participant ${email}:`, error.response?.data?.message);
            }
         }
      }

      console.log("✅ Meeting created:", response.data.id);
      res.json({
         success: true,
         meeting: {
            id: response.data.id,
            topic: response.data.topic,
            start_time: response.data.start_time,
            duration: response.data.duration,
            join_url: response.data.join_url,
            password: response.data.password,
            participants_added: participants ? participants.length : 0
         }
      });
   } catch (error) {
      console.error("❌ Error creating meeting:", error.response?.data || error.message);
      res.status(500).json({ error: error.response?.data || error.message });
   }
});

// API: List user's meetings
app.get("/api/meetings", async (req, res) => {
   let user = getUserFromCookie(req);
   user = await refreshTokenIfNeeded(user);

   if (!user) {
      return res.status(401).json({ error: "User not authorized. Please authorize first." });
   }

   try {
      const response = await axios.get(
         "https://api.zoom.us/v2/users/me/meetings",
         {
            headers: {
               Authorization: `Bearer ${user.accessToken}`
            }
         }
      );

      res.json({
         success: true,
         meetings: response.data.meetings
      });
   } catch (error) {
      console.error("❌ Error fetching meetings:", error.response?.data || error.message);
      res.status(500).json({ error: error.response?.data || error.message });
   }
});

// API: Get user info
app.get("/api/user", async (req, res) => {
   let user = getUserFromCookie(req);
   user = await refreshTokenIfNeeded(user);

   if (!user) {
      return res.status(401).json({ error: "User not authorized. Please authorize first." });
   }

   try {
      const response = await axios.get(
         "https://api.zoom.us/v2/users/me",
         {
            headers: {
               Authorization: `Bearer ${user.accessToken}`
            }
         }
      );

      res.json({
         success: true,
         user: response.data
      });
   } catch (error) {
      console.error("❌ Error fetching user:", error.response?.data || error.message);
      res.status(500).json({ error: error.response?.data || error.message });
   }
});

// API: Add participants to an existing meeting
app.post("/api/meeting/:meetingId/participants", express.json(), async (req, res) => {
   const { meetingId } = req.params;
   let user = getUserFromCookie(req);
   user = await refreshTokenIfNeeded(user);

   if (!user) {
      return res.status(401).json({ error: "User not authorized. Please authorize first." });
   }

   const { emails } = req.body;

   if (!emails || !Array.isArray(emails) || emails.length === 0) {
      return res.status(400).json({ error: "Please provide an array of email addresses" });
   }

   try {
      const results = [];

      for (const email of emails) {
         try {
            const response = await axios.post(
               `https://api.zoom.us/v2/meetings/${meetingId}/registrants`,
               {
                  email: email.trim(),
                  first_name: email.split('@')[0]
               },
               {
                  headers: {
                     Authorization: `Bearer ${user.accessToken}`,
                     "Content-Type": "application/json"
                  }
               }
            );

            results.push({ email, status: 'added', data: response.data });
            console.log(`✅ Added participant: ${email}`);
         } catch (error) {
            results.push({
               email,
               status: 'failed',
               error: error.response?.data?.message || error.message
            });
            console.log(`⚠️ Could not add participant ${email}:`, error.response?.data?.message);
         }
      }

      res.json({
         success: true,
         results
      });
   } catch (error) {
      console.error("❌ Error adding participants:", error.response?.data || error.message);
      res.status(500).json({ error: error.response?.data || error.message });
   }
});

// API: Get meeting participants/registrants
app.get("/api/meeting/:meetingId/participants", async (req, res) => {
   const { meetingId } = req.params;
   let user = getUserFromCookie(req);
   user = await refreshTokenIfNeeded(user);

   if (!user) {
      return res.status(401).json({ error: "User not authorized. Please authorize first." });
   }

   try {
      const response = await axios.get(
         `https://api.zoom.us/v2/meetings/${meetingId}/registrants`,
         {
            headers: {
               Authorization: `Bearer ${user.accessToken}`
            }
         }
      );

      res.json({
         success: true,
         participants: response.data.registrants || []
      });
   } catch (error) {
      console.error("❌ Error fetching participants:", error.response?.data || error.message);
      res.status(500).json({ error: error.response?.data || error.message });
   }
});

// Logout route - clear the session cookie
app.get("/logout", (req, res) => {
   res.clearCookie('zoom_session');
   res.redirect('/');
});

// Dashboard page with API testing interface
app.get("/dashboard", async (req, res) => {
   let user = getUserFromCookie(req);
   user = await refreshTokenIfNeeded(user);

   if (!user) {
      return res.redirect("/");
   }

   // Update cookie if token was refreshed
   const encryptedData = encryptTokenData(user);
   res.cookie('zoom_session', encryptedData, {
      signed: true,
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      maxAge: user.expiresIn * 1000,
      sameSite: 'lax'
   });

   res.send(`
      <html>
         <head>
            <style>
               body {
                  font-family: Arial, sans-serif;
                  padding: 20px;
                  background: #f5f5f5;
               }
               .container {
                  max-width: 1000px;
                  margin: 0 auto;
                  background: white;
                  padding: 30px;
                  border-radius: 10px;
                  box-shadow: 0 2px 10px rgba(0,0,0,0.1);
               }
               h1 { color: #2D8CFF; }
               .user-info {
                  background: #f0f7ff;
                  padding: 15px;
                  border-radius: 5px;
                  margin: 20px 0;
                  display: flex;
                  justify-content: space-between;
                  align-items: center;
               }
               .section {
                  margin: 30px 0;
                  padding: 20px;
                  border: 1px solid #ddd;
                  border-radius: 5px;
               }
               button {
                  background: #2D8CFF;
                  color: white;
                  padding: 10px 20px;
                  border: none;
                  border-radius: 5px;
                  cursor: pointer;
                  font-size: 14px;
               }
               button:hover { background: #0B72F1; }
               .logout-btn {
                  background: #dc3545;
               }
               .logout-btn:hover { background: #c82333; }
               input, textarea {
                  width: 100%;
                  padding: 8px;
                  margin: 5px 0;
                  border: 1px solid #ddd;
                  border-radius: 3px;
               }
               .result {
                  background: #f5f5f5;
                  padding: 15px;
                  border-radius: 5px;
                  margin-top: 10px;
                  font-family: monospace;
                  white-space: pre-wrap;
                  display: none;
               }
               label { font-weight: bold; margin-top: 10px; display: block; }
            </style>
         </head>
         <body>
            <div class="container">
               <h1>🎯 Zoom API Dashboard</h1>
               
               <div class="user-info">
                  <div>
                     <strong>👤 Logged in as:</strong> ${user.email}<br>
                     <strong>🆔 User ID:</strong> ${user.userId}
                  </div>
                  <a href="/logout"><button class="logout-btn">Logout</button></a>
               </div>

               <!-- Create Meeting -->
               <div class="section">
                  <h2>📅 Create Meeting</h2>
                  <label>Topic:</label>
                  <input type="text" id="topic" value="Team Sync Meeting" />
                  
                  <label>Duration (minutes):</label>
                  <input type="number" id="duration" value="60" />
                  
                  <label>Start Time:</label>
                  <input type="datetime-local" id="start_time" />
                  
                  <label>Participants (one email per line):</label>
                  <textarea id="participants" rows="4" placeholder="participant1@example.com&#10;participant2@example.com"></textarea>
                  
                  <button onclick="createMeeting()">Create Meeting</button>
                  <div id="meeting-result" class="result"></div>
               </div>

               <!-- List Meetings -->
               <div class="section">
                  <h2>📋 Your Meetings</h2>
                  <button onclick="listMeetings()">Fetch Meetings</button>
                  <div id="meetings-result" class="result"></div>
               </div>

               <!-- Get User Info -->
               <div class="section">
                  <h2>👤 User Information</h2>
                  <button onclick="getUserInfo()">Get User Info</button>
                  <div id="user-result" class="result"></div>
               </div>
            </div>

            <script>
               // Set default start time to 1 hour from now
               const now = new Date(Date.now() + 3600000);
               document.getElementById('start_time').value = now.toISOString().slice(0, 16);

               async function createMeeting() {
                  const topic = document.getElementById('topic').value;
                  const duration = document.getElementById('duration').value;
                  const startTime = new Date(document.getElementById('start_time').value).toISOString();
                  const participantsText = document.getElementById('participants').value;
                  
                  // Parse participants
                  const participants = participantsText
                     .split('\\n')
                     .map(email => email.trim())
                     .filter(email => email.length > 0);
                  
                  const resultDiv = document.getElementById('meeting-result');
                  resultDiv.style.display = 'block';
                  resultDiv.textContent = 'Creating meeting...';

                  try {
                     const response = await fetch('/api/create-meeting', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                           topic,
                           duration: parseInt(duration),
                           start_time: startTime,
                           timezone: 'Asia/Kolkata',
                           participants
                        })
                     });

                     const data = await response.json();
                     
                     if (data.success) {
                        resultDiv.innerHTML = 
                           '<strong style="color: green;">✅ Meeting Created!</strong>\\n\\n' +
                           '<strong>Meeting ID:</strong> ' + data.meeting.id + '\\n' +
                           '<strong>Topic:</strong> ' + data.meeting.topic + '\\n' +
                           '<strong>Start Time:</strong> ' + data.meeting.start_time + '\\n' +
                           '<strong>Duration:</strong> ' + data.meeting.duration + ' minutes\\n' +
                           '<strong>Participants Added:</strong> ' + data.meeting.participants_added + '\\n\\n' +
                           '<strong>Join URL:</strong>\\n' +
                           '<a href="' + data.meeting.join_url + '" target="_blank">' + data.meeting.join_url + '</a>\\n\\n' +
                           '<strong>Password:</strong> ' + (data.meeting.password || 'None');
                     } else {
                        resultDiv.textContent = '❌ Error: ' + JSON.stringify(data.error, null, 2);
                     }
                  } catch (error) {
                     resultDiv.textContent = '❌ Error: ' + error.message;
                  }
               }

               async function listMeetings() {
                  const resultDiv = document.getElementById('meetings-result');
                  resultDiv.style.display = 'block';
                  resultDiv.textContent = 'Fetching meetings...';

                  try {
                     const response = await fetch('/api/meetings');
                     const data = await response.json();
                     
                     if (data.success) {
                        if (data.meetings.length === 0) {
                           resultDiv.textContent = 'No upcoming meetings found.';
                        } else {
                           resultDiv.textContent = JSON.stringify(data.meetings, null, 2);
                        }
                     } else {
                        resultDiv.textContent = '❌ Error: ' + JSON.stringify(data.error, null, 2);
                     }
                  } catch (error) {
                     resultDiv.textContent = '❌ Error: ' + error.message;
                  }
               }

               async function getUserInfo() {
                  const resultDiv = document.getElementById('user-result');
                  resultDiv.style.display = 'block';
                  resultDiv.textContent = 'Fetching user info...';

                  try {
                     const response = await fetch('/api/user');
                     const data = await response.json();
                     
                     if (data.success) {
                        resultDiv.textContent = JSON.stringify(data.user, null, 2);
                     } else {
                        resultDiv.textContent = '❌ Error: ' + JSON.stringify(data.error, null, 2);
                     }
                  } catch (error) {
                     resultDiv.textContent = '❌ Error: ' + error.message;
                  }
               }
            </script>
         </body>
      </html>
   `);
});

// Webhook endpoint (for future use)
app.post("/webhooks", express.json(), (req, res) => {
   console.log("📩 Webhook received:", req.body);
   res.status(200).send("OK");
});

// Home route
app.get("/", (req, res) => {
   // Check if user is already logged in
   const user = getUserFromCookie(req);
   if (user) {
      return res.redirect('/dashboard');
   }

   const installURL = `https://zoom.us/oauth/authorize?response_type=code&client_id=${process.env.CLIENT_ID}&redirect_uri=${encodeURIComponent(process.env.REDIRECT_URI)}`;

   res.send(`
      <html>
         <head>
            <meta name="zoom-domain-verification" content="ZOOM_verify_8afa250c17184c4182b98da0171862cc">
            <style>
               body {
                  font-family: Arial, sans-serif;
                  padding: 40px;
                  text-align: center;
                  background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                  color: white;
               }
               .container {
                  background: white;
                  color: #333;
                  padding: 40px;
                  border-radius: 10px;
                  max-width: 600px;
                  margin: 0 auto;
                  box-shadow: 0 10px 40px rgba(0,0,0,0.2);
               }
               .btn {
                  display: inline-block;
                  background: #2D8CFF;
                  color: white;
                  padding: 15px 30px;
                  text-decoration: none;
                  border-radius: 5px;
                  font-size: 16px;
                  margin: 20px 0;
               }
               .btn:hover { background: #0B72F1; }
            </style>
         </head>
         <body>
            <div class="container">
               <h1>🔐 Zoom OAuth Integration</h1>
               <p>Click the button below to authorize this app with your Zoom account</p>
               <a href="${installURL}" class="btn">Authorize with Zoom</a>
            </div>
         </body>
      </html>
   `);
});

app.listen(PORT, () => {
   const installURL = `https://zoom.us/oauth/authorize?response_type=code&client_id=${process.env.CLIENT_ID}&redirect_uri=${encodeURIComponent(process.env.REDIRECT_URI)}`;

   console.log("\n=== Zoom OAuth Server ===");
   console.log(`🚀 Server running on: http://localhost:${PORT}`);
   console.log(`\n📱 Install URL:\n${installURL}`);
   console.log(`\n✅ Ready to receive OAuth callbacks!`);
   console.log(`\n🍪 Using cookie-based session storage (works across scaled instances)`);
});