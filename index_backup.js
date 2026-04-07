const express = require("express");
const app = express();
app.use(express.json());

app.post("/", async (req, res) => {
  try {
    const accountSid = process.env.TWILIO_ACCOUNT_SID;
    const authToken = process.env.TWILIO_AUTH_TOKEN;
    const verifySid = process.env.TWILIO_VERIFY_SID;

    if (!accountSid || !authToken || !verifySid) {
      return res.status(500).json({
        success: false,
        error: "Missing Twilio environment variables"
      });
    }

    const client = require("twilio")(accountSid, authToken);

    const phone = req.body.phone;
    if (!phone) {
      return res.status(400).json({ success: false, error: "Missing phone" });
    }

    const result = await client.verify.v2
      .services(verifySid)
      .verifications.create({ to: phone, channel: "sms" });

    return res.json({ success: true, sid: result.sid });
  } catch (err) {
    return res.status(500).json({ success: false, error: err.message });
  }
});

const port = process.env.PORT || 8080;
app.listen(port, () => {
  console.log("sendverification running on port " + port);
});
