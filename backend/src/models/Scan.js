const mongoose = require('mongoose');

const ScanSchema = new mongoose.Schema(
  {
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', index: true },
    kind: { type: String, enum: ['url', 'email'], required: true },
    input: { type: String, required: true },
    label: { type: String, enum: ['phishing', 'suspicious', 'safe'], required: true },
    isPhishing: { type: Boolean, required: true },
    confidence: { type: Number, required: true },
    probabilityPhishing: { type: Number, required: true },
    details: { type: mongoose.Schema.Types.Mixed },
  },
  { timestamps: true }
);

module.exports = mongoose.model('Scan', ScanSchema);
